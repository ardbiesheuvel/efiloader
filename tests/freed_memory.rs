// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for the permissions of memory that the EFI runtime frees on behalf of images: before it
//! frees memory whose permissions may have been changed, i.e., the memory occupied by an image that
//! is unloaded, and pages that an image frees via FreePages(), it maps it read-write and
//! non-executable again, as free memory is, and if that fails, it leaks the memory instead. These
//! live in a separate test binary, given that they need a MemoryMapper of their own.

mod common;
use common::*;

use core::ops::Range;
use efiloader::memorytype::{EFI_MEMORY_RO, EFI_MEMORY_XP};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

/// The ranges that were mapped read-write and non-executable
static RESTORED: Mutex<Vec<Range<usize>>> = Mutex::new(Vec::new());
/// Makes mapping ranges read-write and non-executable fail
static FAIL_RESTORE: AtomicBool = AtomicBool::new(false);

/// Maps memory like the default harness does, but records the ranges that are mapped read-write
/// and non-executable, and fails to map them if FAIL_RESTORE is set.
struct RecordingMapper;

impl efiloader::MemoryMapper for RecordingMapper {
    fn remap_range(&self, range: &Range<usize>, set: u64, clr: u64) -> Result<(), &str> {
        if (set, clr) == (EFI_MEMORY_XP, EFI_MEMORY_RO) {
            RESTORED.lock().unwrap().push(range.clone());
            if FAIL_RESTORE.load(SeqCst) {
                return Err("remapping failed");
            }
        }
        Mapper.remap_range(range, set, clr)
    }

    fn query_range(&self, range: &Range<usize>) -> Option<u64> {
        Mapper.query_range(range)
    }
}

fn setup_recording() -> Efi {
    let efi = setup_with(|_| {}, RecordingMapper, None::<NoRandom>);
    RESTORED.lock().unwrap().clear();
    FAIL_RESTORE.store(false, SeqCst);
    efi
}

/// Returns the ranges that were mapped read-write and non-executable, and forgets about them
fn take_restored() -> Vec<Range<usize>> {
    core::mem::take(&mut *RESTORED.lock().unwrap())
}

extern "efiapi" fn entry(_image_handle: Handle, _system_table: *mut SystemTable) -> Status {
    Status::EFI_SUCCESS
}

/// Loads an image, unloads it again using UnloadImage(), and returns the range that it occupied
fn load_and_unload(efi: &Efi) -> Range<u64> {
    let handle = efi.load_image(&pe_image(entry)).unwrap();
    let li = efi
        .handle_protocol(handle, &EFI_LOADED_IMAGE_PROTOCOL_GUID)
        .unwrap();
    // SAFETY: The interface is an EFI_LOADED_IMAGE_PROTOCOL instance.
    let li: LoadedImageProtocol = unsafe { core::ptr::read(li.cast()) };
    let base = li.image_base as u64;
    let size = li.image_size.next_multiple_of(PAGE);

    // Forget about any sections that were mapped read-write and non-executable by LoadImage()
    take_restored();
    // SAFETY: UnloadImage() takes no pointer arguments.
    assert_eq!(
        unsafe { (efi.bs().unload_image)(handle) },
        Status::EFI_SUCCESS
    );
    base..base + size
}

fn allocate_pages(efi: &Efi, pages: usize) -> u64 {
    let mut memory = 0;
    // SAFETY: `memory` is a valid EFI_PHYSICAL_ADDRESS.
    let status = unsafe {
        (efi.bs().allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, pages, &mut memory)
    };
    assert_eq!(status, Status::EFI_SUCCESS);
    memory
}

fn free_pages(efi: &Efi, memory: u64, pages: usize) -> Status {
    // SAFETY: FreePages() does not access the memory it frees.
    unsafe { (efi.bs().free_pages)(memory, pages) }
}

fn to_usize(range: Range<u64>) -> Range<usize> {
    range.start as usize..range.end as usize
}

/// UnloadImage() maps the memory that the image occupied read-write and non-executable, and frees
/// it.
#[test]
fn unloaded_images_are_restored_and_freed() {
    let efi = setup_recording();
    let range = load_and_unload(&efi);

    assert_eq!(take_restored(), [to_usize(range.clone())]);
    assert_eq!(
        efi.memory_map().type_of(range),
        Some(EFI_CONVENTIONAL_MEMORY)
    );
}

/// If the memory that the image occupied cannot be mapped read-write and non-executable, it is not
/// freed, rather than handed out again with the permissions that the image was mapped with.
#[test]
fn unloaded_images_that_cannot_be_restored_are_not_freed() {
    let efi = setup_recording();
    FAIL_RESTORE.store(true, SeqCst);
    let range = load_and_unload(&efi);

    assert_eq!(take_restored(), [to_usize(range.clone())]);
    assert_eq!(efi.memory_map().type_of(range), Some(EFI_LOADER_CODE));
}

/// FreePages() maps the pages read-write and non-executable, given that an image may have changed
/// their permissions using the memory attribute protocol, and frees them.
#[test]
fn freed_pages_are_restored_and_freed() {
    let efi = setup_recording();
    let base = allocate_pages(&efi, 2);
    assert!(take_restored().is_empty());

    assert_eq!(free_pages(&efi, base, 2), Status::EFI_SUCCESS);
    assert_eq!(take_restored(), [to_usize(base..base + 2 * PAGE)]);
    assert_eq!(
        efi.memory_map().type_of(base..base + 2 * PAGE),
        Some(EFI_CONVENTIONAL_MEMORY)
    );
}

/// When FreePages() frees part of an allocation, only that part is mapped read-write and
/// non-executable.
#[test]
fn freed_parts_of_allocations_are_restored() {
    let efi = setup_recording();
    let base = allocate_pages(&efi, 3);

    assert_eq!(free_pages(&efi, base + PAGE, 1), Status::EFI_SUCCESS);
    assert_eq!(take_restored(), [to_usize(base + PAGE..base + 2 * PAGE)]);

    assert_eq!(free_pages(&efi, base, 1), Status::EFI_SUCCESS);
    assert_eq!(free_pages(&efi, base + 2 * PAGE, 1), Status::EFI_SUCCESS);
}

/// If the pages cannot be mapped read-write and non-executable, FreePages() does not free them,
/// but it does not report an error either, given that the caller can do nothing about it.
#[test]
fn freed_pages_that_cannot_be_restored_are_not_freed() {
    let efi = setup_recording();
    let base = allocate_pages(&efi, 2);
    FAIL_RESTORE.store(true, SeqCst);

    assert_eq!(free_pages(&efi, base, 2), Status::EFI_SUCCESS);
    assert_eq!(take_restored(), [to_usize(base..base + 2 * PAGE)]);
    assert_eq!(
        efi.memory_map().type_of(base..base + 2 * PAGE),
        Some(EFI_LOADER_DATA)
    );
}

/// FreePages() leaves the permissions of pages that it refuses to free alone: they may be in use
/// by somebody else, e.g., the code of the image calling it.
#[test]
fn pages_that_are_not_freed_are_not_restored() {
    let efi = setup_recording();

    // Pages exceeding an allocation
    let base = allocate_pages(&efi, 1);
    assert_eq!(free_pages(&efi, base, 2), Status::EFI_NOT_FOUND);

    // Pages that were not allocated via AllocatePages()
    let free = efi.memory_map().find_free_pages(1).unwrap();
    assert_eq!(free_pages(&efi, free, 1), Status::EFI_NOT_FOUND);
    let system_table = efi.system_table_ptr() as u64 & !(PAGE - 1);
    assert_eq!(free_pages(&efi, system_table, 1), Status::EFI_NOT_FOUND);

    assert!(take_restored().is_empty());
    assert_eq!(free_pages(&efi, base, 1), Status::EFI_SUCCESS);
}
