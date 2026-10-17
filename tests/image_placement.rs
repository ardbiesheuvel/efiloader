// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for EfiContext::set_randomize_image_placement(), which permits embedders to have images
//! allocated top down rather than placed at random. These live in a separate test binary, given
//! that randomization requires the EFI runtime to have a source of randomness, and that the setting
//! applies to all images that are loaded subsequently, and so each test sets it as it needs.

mod common;
use common::*;

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// The protocol that efiloader installs onto the handles of images that it placed at random, so
/// that the Linux EFI stub does not move the kernel again. (Linux calls it
/// LINUX_EFI_LOADED_IMAGE_FIXED_GUID, as it tells the stub that the placement is fixed.)
const LINUX_EFI_LOADED_IMAGE_RAND_GUID: Guid = Guid {
    data1: 0xf5a37b6d,
    data2: 0x3344,
    data3: 0x42a5,
    data4: [0xb6, 0xbb, 0x97, 0x86, 0x48, 0xc1, 0x89, 0x0a],
};

/// A source of randomness that always succeeds, using a 64-bit xorshift generator
struct XorShift;

impl efiloader::Random for XorShift {
    fn get_entropy(&self, bytes: &mut [u8], _use_raw: bool) -> bool {
        static STATE: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
        for b in bytes.iter_mut() {
            let mut x = STATE.load(SeqCst);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            STATE.store(x, SeqCst);
            *b = x as u8;
        }
        true
    }
}

fn setup_randomness(randomize: bool) -> Efi {
    let efi = setup_with(|_| {}, Mapper, Some(XorShift));
    efi.context().set_randomize_image_placement(randomize);
    efi
}

extern "efiapi" fn entry(_image_handle: Handle, _system_table: *mut SystemTable) -> Status {
    Status::EFI_SUCCESS
}

/// Loads an image, and returns its handle and the address that it was loaded at
fn load(efi: &Efi) -> (Handle, u64) {
    let handle = efi.load_image(&pe_image(entry)).unwrap();
    let li = efi
        .handle_protocol(handle, &EFI_LOADED_IMAGE_PROTOCOL_GUID)
        .unwrap();
    // SAFETY: The interface is an EFI_LOADED_IMAGE_PROTOCOL instance.
    let li: LoadedImageProtocol = unsafe { core::ptr::read(li.cast()) };
    (handle, li.image_base as u64)
}

fn unload(efi: &Efi, handle: Handle) {
    // SAFETY: UnloadImage() takes no pointer arguments.
    assert_eq!(
        unsafe { (efi.bs().unload_image)(handle) },
        Status::EFI_SUCCESS
    );
}

/// By default, images are placed at random if a source of randomness is available, and marked as
/// such.
#[test]
fn images_are_placed_at_random_by_default() {
    let efi = setup_randomness(true);
    let (handle, _) = load(&efi);
    assert!(
        efi.handle_protocol(handle, &LINUX_EFI_LOADED_IMAGE_RAND_GUID)
            .is_ok()
    );
    unload(&efi, handle);
}

/// If randomization is disabled, images are not marked as placed at random, and are allocated top
/// down, and so an image that is loaded after another one has been unloaded again takes its place.
#[test]
fn images_are_allocated_top_down_if_randomization_is_disabled() {
    let efi = setup_randomness(false);
    let (first, base) = load(&efi);
    assert_eq!(
        efi.handle_protocol(first, &LINUX_EFI_LOADED_IMAGE_RAND_GUID),
        Err(Status::EFI_UNSUPPORTED)
    );
    unload(&efi, first);

    let (second, second_base) = load(&efi);
    assert_eq!(second_base, base);
    unload(&efi, second);
}
