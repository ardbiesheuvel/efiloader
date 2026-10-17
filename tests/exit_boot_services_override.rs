// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for EfiContext::override_exit_boot_services_handler(), which permits embedders to provide
//! their own implementation of ExitBootServices(), e.g., one that captures the state of the image
//! so that the embedder can resume it later, and for EfiContext::memmap_key(), which such an
//! implementation uses to validate the map key it is passed. These live in a separate test binary,
//! given that the override applies to all subsequent calls to ExitBootServices().

mod common;
use common::*;

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

static CALLS: AtomicUsize = AtomicUsize::new(0);
static IMAGE_HANDLE: AtomicUsize = AtomicUsize::new(0);

extern "efiapi" fn exit_boot_services(image_handle: Handle, map_key: usize) -> Status {
    CALLS.fetch_add(1, SeqCst);
    IMAGE_HANDLE.store(image_handle, SeqCst);
    if map_key != efiloader::context().memmap_key() {
        return Status::EFI_INVALID_PARAMETER;
    }
    Status::EFI_SUCCESS
}

/// ExitBootServices() calls the override with the arguments it is passed, and returns what the
/// override returns. The boot services table remains valid. memmap_key() returns the map key that
/// GetMemoryMap() returns, and so the override can tell a current map key from a stale one.
#[test]
fn exit_boot_services_can_be_overridden() {
    let efi = setup();
    efi.context()
        .override_exit_boot_services_handler(exit_boot_services);
    // SAFETY: The boot services table pointer in the system table is valid.
    assert!(unsafe { table_crc_is_valid(efi.system_table().boot_services.cast()) });

    let bs = efi.bs();
    let image_handle = efi.image_handle();
    let map_key = efi.memory_map().map_key;
    assert_eq!(efi.context().memmap_key(), map_key);

    // SAFETY: ExitBootServices() takes no pointer arguments.
    let status = unsafe { (bs.exit_boot_services)(image_handle, map_key.wrapping_add(1)) };
    assert_eq!(status, Status::EFI_INVALID_PARAMETER);
    assert_eq!(CALLS.load(SeqCst), 1);

    // SAFETY: ExitBootServices() takes no pointer arguments.
    let status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
    assert_eq!(status, Status::EFI_SUCCESS);
    assert_eq!(CALLS.load(SeqCst), 2);
    assert_eq!(IMAGE_HANDLE.load(SeqCst), image_handle);
}
