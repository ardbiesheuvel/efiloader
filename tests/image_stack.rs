// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for EfiContext::set_image_stack(), which permits embedders to provide the stack that
//! images are started on. These live in a separate test binary, given that the stack is used for
//! all images that are started subsequently.
//!
//! The images record the address of a local variable, which lives on the stack they run on.

mod common;
use common::*;

use core::ffi::c_void;
use core::hint::black_box;
use core::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

const STACK_SIZE: usize = 1 << 20;

/// The address of a local variable of the image started by the test
static PARENT_SP: AtomicUsize = AtomicUsize::new(0);
/// The address of a local variable of the image started by that image, if any
static CHILD_SP: AtomicUsize = AtomicUsize::new(0);
/// The image that the image started by the test loads and starts
static CHILD_IMAGE: OnceLock<Vec<u8>> = OnceLock::new();

/// Returns the address of a local variable, i.e., an address on the current stack
#[inline(never)]
fn stack_address() -> usize {
    let local = 0u8;
    black_box(ptr::addr_of!(local)) as usize
}

/// Provides a stack to the EFI runtime, and returns the range it covers
fn setup_stack(efi: &Efi) -> (usize, usize) {
    static STACK: OnceLock<(usize, usize)> = OnceLock::new();
    let (base, top) = *STACK.get_or_init(|| {
        let stack = Box::leak(vec![0u8; STACK_SIZE].into_boxed_slice());
        let base = stack.as_mut_ptr() as usize;
        (base, (base + STACK_SIZE) & !15)
    });
    // SAFETY: `top` is 16 byte aligned, and the memory below it is not used by anything else and
    // remains valid for the remaining lifetime of the process.
    unsafe { efi.context().set_image_stack(top as *mut u8) };
    (base, top)
}

fn reset() {
    PARENT_SP.store(0, SeqCst);
    CHILD_SP.store(0, SeqCst);
}

extern "efiapi" fn child_entry(_image_handle: Handle, _system_table: *mut SystemTable) -> Status {
    CHILD_SP.store(stack_address(), SeqCst);
    Status::EFI_SUCCESS
}

extern "efiapi" fn leaf_entry(_image_handle: Handle, _system_table: *mut SystemTable) -> Status {
    PARENT_SP.store(stack_address(), SeqCst);
    Status::EFI_SUCCESS
}

/// An image entry point that loads and starts CHILD_IMAGE
extern "efiapi" fn parent_entry(image_handle: Handle, system_table: *mut SystemTable) -> Status {
    PARENT_SP.store(stack_address(), SeqCst);
    let image = CHILD_IMAGE.get().unwrap();
    // SAFETY: The system table pointer passed to the entry point is valid, and so is the boot
    // services table pointer it holds. `image` is a buffer of `image.len()` bytes.
    unsafe {
        let bs = ptr::read((*system_table).boot_services);
        let mut child = 0;
        let status = (bs.load_image)(
            0,
            image_handle,
            ptr::null_mut(),
            image.as_ptr() as *mut c_void,
            image.len(),
            &mut child,
        );
        if status != Status::EFI_SUCCESS {
            return status;
        }
        let mut exit_data_size = 0;
        let mut exit_data = ptr::null_mut();
        (bs.start_image)(child, &mut exit_data_size, &mut exit_data)
    }
}

fn start_image(efi: &Efi, image_handle: Handle) -> Status {
    let mut exit_data_size = 0;
    let mut exit_data = ptr::null_mut();
    // SAFETY: All pointers are valid.
    unsafe { (efi.bs().start_image)(image_handle, &mut exit_data_size, &mut exit_data) }
}

/// StartImage() runs the image on the stack provided by the embedder.
#[test]
fn images_run_on_the_stack_provided_by_the_embedder() {
    let efi = setup();
    let (base, top) = setup_stack(&efi);
    reset();

    let handle = efi.load_image(&pe_image(leaf_entry)).unwrap();
    assert_eq!(start_image(&efi, handle), Status::EFI_SUCCESS);
    let sp = PARENT_SP.load(SeqCst);
    assert!(
        (base..top).contains(&sp),
        "{sp:#x} not in {base:#x}..{top:#x}"
    );
}

/// An image that is started by another image runs on the same stack, below the frames of the
/// image that started it, rather than at the top of the stack, which would clobber those frames.
#[test]
fn images_started_by_images_run_below_their_parent() {
    let efi = setup();
    let (base, top) = setup_stack(&efi);
    reset();

    CHILD_IMAGE.get_or_init(|| pe_image(child_entry));
    let handle = efi.load_image(&pe_image(parent_entry)).unwrap();
    assert_eq!(start_image(&efi, handle), Status::EFI_SUCCESS);
    let parent = PARENT_SP.load(SeqCst);
    let child = CHILD_SP.load(SeqCst);
    assert!(
        (base..top).contains(&parent),
        "{parent:#x} not in {base:#x}..{top:#x}"
    );
    assert!(
        (base..parent).contains(&child),
        "{child:#x} not in {base:#x}..{parent:#x}"
    );
}
