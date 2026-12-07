// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! A minimal first-fit heap allocator, implementing the subset of the `linked_list_allocator`
//! crate's `Heap` API that is used by the EFI pool allocator.
//!
//! Free memory is kept on an address ordered singly linked list of holes, whose headers live in
//! the free memory itself. All sizes are rounded up to, and all blocks are aligned to, at least
//! `MIN_SIZE` bytes, which guarantees that every fragment can hold a hole header.

use core::alloc::Layout;
use core::mem::{align_of, size_of, MaybeUninit};
use core::ptr::{self, NonNull};

struct Hole {
    size: usize,
    next: Option<NonNull<Hole>>,
}

const MIN_SIZE: usize = 2 * size_of::<usize>();
const _: () = assert!(size_of::<Hole>() <= MIN_SIZE && align_of::<Hole>() <= MIN_SIZE);

pub(crate) struct Heap {
    bottom: *mut u8,
    size: usize,
    head: Option<NonNull<Hole>>,
}

// SAFETY: the heap only hands out memory it owns
unsafe impl Send for Heap {}

fn round_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

impl Heap {
    /// Create a heap covering `mem`, which must be `MIN_SIZE` aligned.
    pub(crate) fn from_slice(mem: &'static mut [MaybeUninit<u8>]) -> Heap {
        let mut h = Heap {
            bottom: mem.as_mut_ptr() as *mut u8,
            size: 0,
            head: None,
        };
        // SAFETY: we own `mem`
        unsafe { h.extend(mem.len() & !(MIN_SIZE - 1)) };
        h
    }

    pub(crate) fn bottom(&self) -> *mut u8 {
        self.bottom
    }

    fn layout_size_align(layout: &Layout) -> (usize, usize) {
        let align = layout.align().max(MIN_SIZE);
        (round_up(layout.size().max(1), MIN_SIZE), align)
    }

    /// Add the `by` bytes of memory that immediately follow the heap to the heap.
    ///
    /// # Safety
    ///
    /// The memory in question must be owned by the caller and unused.
    pub(crate) unsafe fn extend(&mut self, by: usize) {
        let by = by & !(MIN_SIZE - 1);
        if by == 0 {
            return;
        }
        // SAFETY: the caller guarantees ownership
        let top = unsafe { self.bottom.add(self.size) };
        self.size += by;
        // SAFETY: the region is unused, aligned and large enough to carry a hole header
        unsafe { self.free_region(top, by) };
    }

    pub(crate) fn allocate_first_fit(&mut self, layout: Layout) -> Result<NonNull<u8>, ()> {
        let (size, align) = Self::layout_size_align(&layout);

        let mut prev: Option<NonNull<Hole>> = None;
        let mut cur = self.head;
        while let Some(mut h) = cur {
            // SAFETY: all holes on the list are valid
            let hole = unsafe { h.as_mut() };
            let start = h.as_ptr() as usize;
            let end = start + hole.size;

            let mut a = round_up(start, align);
            if a != start && a - start < MIN_SIZE {
                a += align;
            }

            if a + size <= end {
                let next = hole.next;

                // Unlink the hole
                match prev {
                    // SAFETY: valid hole
                    Some(mut p) => unsafe { p.as_mut().next = next },
                    None => self.head = next,
                }

                // Return the leading and trailing fragments to the free list
                // SAFETY: both fragments are unused memory owned by the heap
                unsafe {
                    if a > start {
                        self.free_region(start as *mut u8, a - start);
                    }
                    if end > a + size {
                        self.free_region((a + size) as *mut u8, end - (a + size));
                    }
                }
                return NonNull::new(a as *mut u8).ok_or(());
            }
            prev = cur;
            cur = hole.next;
        }
        Err(())
    }

    /// Return the allocation at `ptr` to the heap.
    ///
    /// # Safety
    ///
    /// `ptr` and `layout` must describe a live allocation returned by `allocate_first_fit()`.
    pub(crate) unsafe fn deallocate(&mut self, ptr: NonNull<u8>, layout: Layout) {
        let (size, _) = Self::layout_size_align(&layout);
        // SAFETY: guaranteed by the caller
        unsafe { self.free_region(ptr.as_ptr(), size) };
    }

    /// Insert `[addr, addr + size)` into the address ordered free list, merging it with its
    /// neighbours where possible.
    ///
    /// # Safety
    ///
    /// `[addr, addr + size)` must be unused memory that is owned by the heap, and that is not on
    /// the free list already. `addr` must be `MIN_SIZE` aligned, and `size` must be a non-zero
    /// multiple of `MIN_SIZE`.
    unsafe fn free_region(&mut self, addr: *mut u8, size: usize) {
        let start = addr as usize;
        let end = start + size;

        let mut prev: Option<NonNull<Hole>> = None;
        let mut cur = self.head;
        while let Some(h) = cur {
            if h.as_ptr() as usize > start {
                break;
            }
            prev = cur;
            // SAFETY: valid hole
            cur = unsafe { h.as_ref().next };
        }

        // Merge with the following hole if adjacent
        let (size, next) = match cur {
            // SAFETY: valid hole
            Some(n) if n.as_ptr() as usize == end => unsafe {
                (size + n.as_ref().size, n.as_ref().next)
            },
            _ => (size, cur),
        };

        // Merge with the preceding hole if adjacent
        if let Some(mut p) = prev {
            // SAFETY: valid hole
            let ph = unsafe { p.as_mut() };
            if p.as_ptr() as usize + ph.size == start {
                ph.size += size;
                ph.next = next;
                return;
            }
        }

        let new = addr as *mut Hole;
        // SAFETY: `addr` is MIN_SIZE aligned unused memory of at least MIN_SIZE bytes
        unsafe { ptr::write(new, Hole { size, next }) };
        let new = NonNull::new(new);
        match prev {
            // SAFETY: valid hole
            Some(mut p) => unsafe { p.as_mut().next = new },
            None => self.head = new,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Returns a heap covering `size` bytes of page aligned memory, which is followed by `spare`
    /// bytes that may be added to it using `extend()`. The memory is leaked.
    fn new_heap(size: usize, spare: usize) -> Heap {
        let layout = Layout::from_size_align(size + spare, 4096).unwrap();
        // SAFETY: the layout has a non-zero size
        let mem = unsafe { alloc::alloc::alloc(layout) };
        assert!(!mem.is_null());
        // SAFETY: `mem` points to `size + spare` bytes, which are never used for anything else
        Heap::from_slice(unsafe { core::slice::from_raw_parts_mut(mem.cast(), size) })
    }

    /// A simple xorshift pseudo random number generator, so that test runs are reproducible
    fn xorshift(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state as usize
    }

    /// Allocations honour the requested alignment, lie within the heap, and do not overlap.
    #[test]
    fn allocations_are_aligned_and_disjoint() {
        const SIZE: usize = 512 * 1024;
        let mut heap = new_heap(SIZE, 0);
        let bottom = heap.bottom() as usize;

        let mut blocks = Vec::new();
        for (fill, size) in [1, 7, 16, 33, 100, 4096, 5000].into_iter().enumerate() {
            for align in [1, 8, 16, 64, 512, 4096] {
                let layout = Layout::from_size_align(size, align).unwrap();
                let p = heap.allocate_first_fit(layout).unwrap().as_ptr();
                // SAFETY: `p` points to an allocation of `size` bytes
                unsafe { ptr::write_bytes(p, fill as u8, size) };
                blocks.push((p as usize, layout, fill as u8));
            }
        }

        blocks.sort_unstable_by_key(|&(start, _, _)| start);
        for (n, &(start, layout, fill)) in blocks.iter().enumerate() {
            let end = start + layout.size();
            assert_eq!(start % layout.align(), 0);
            assert!(start >= bottom && end <= bottom + SIZE);
            if let Some(&(next, _, _)) = blocks.get(n + 1) {
                assert!(end <= next);
            }
            // SAFETY: `start` points to an allocation of `layout.size()` bytes
            let bytes = unsafe { core::slice::from_raw_parts(start as *const u8, layout.size()) };
            assert!(bytes.iter().all(|&b| b == fill));
        }
    }

    /// Freeing all allocations, in any order, merges the free memory back into a single hole that
    /// covers the entire heap.
    #[test]
    fn freed_memory_is_merged() {
        const SIZE: usize = 64 * 1024;
        let mut heap = new_heap(SIZE, 0);
        let mut state = 0x2545_f491_4f6c_dd1d;

        for _ in 0..16 {
            let mut blocks = Vec::new();
            loop {
                let size = 1 + xorshift(&mut state) % 2048;
                let align = 1 << (xorshift(&mut state) % 8);
                let layout = Layout::from_size_align(size, align).unwrap();
                match heap.allocate_first_fit(layout) {
                    Ok(p) => blocks.push((p, layout)),
                    Err(()) => break,
                }
            }
            while !blocks.is_empty() {
                let (p, layout) = blocks.swap_remove(xorshift(&mut state) % blocks.len());
                // SAFETY: `p` and `layout` describe a live allocation
                unsafe { heap.deallocate(p, layout) };
            }

            let all = Layout::from_size_align(SIZE, MIN_SIZE).unwrap();
            let p = heap.allocate_first_fit(all).unwrap();
            assert_eq!(p.as_ptr(), heap.bottom());
            // SAFETY: `p` and `all` describe a live allocation
            unsafe { heap.deallocate(p, all) };
        }
    }

    /// Allocations fail if no hole is large enough, and freed memory can be allocated again.
    #[test]
    fn exhausted_heap_fails_allocations() {
        let mut heap = new_heap(4096, 0);
        let page = Layout::from_size_align(4096, MIN_SIZE).unwrap();

        let p = heap.allocate_first_fit(page).unwrap();
        assert!(heap.allocate_first_fit(Layout::new::<u8>()).is_err());
        // SAFETY: `p` and `page` describe a live allocation
        unsafe { heap.deallocate(p, page) };
        assert_eq!(heap.allocate_first_fit(page), Ok(p));
    }

    /// extend() adds the memory that follows the heap, merging it with a hole at the top.
    #[test]
    fn extend_adds_memory_at_the_top() {
        let mut heap = new_heap(4096, 8192);
        let half = Layout::from_size_align(2048, MIN_SIZE).unwrap();
        let rest = Layout::from_size_align(2048 + 8192, MIN_SIZE).unwrap();

        let p = heap.allocate_first_fit(half).unwrap();
        assert_eq!(p.as_ptr(), heap.bottom());
        assert!(heap.allocate_first_fit(rest).is_err());

        // SAFETY: the 8 KiB that follow the heap are owned by it, and unused
        unsafe { heap.extend(8192) };
        let q = heap.allocate_first_fit(rest).unwrap();
        assert_eq!(q.as_ptr() as usize, p.as_ptr() as usize + 2048);
    }
}
