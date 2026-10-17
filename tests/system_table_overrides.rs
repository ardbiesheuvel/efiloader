// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for EfiContext::system_table(), set_runtime_services_table() and set_firmware_vendor(),
//! which permit embedders to hand over the runtime services of another firmware to the OS, and to
//! identify themselves as the firmware vendor. These live in a separate test binary, given that
//! they change the system table that all tests in a test binary share.

mod common;
use common::*;

/// system_table() returns the system table that is passed to the entry points of EFI images.
#[test]
fn system_table_is_the_one_passed_to_images() {
    let efi = setup();
    assert_eq!(
        efi.context().system_table() as usize,
        efi.system_table_ptr() as usize
    );
}

/// set_firmware_vendor() points FirmwareVendor to a NUL terminated UTF-16 copy of the string in
/// EfiRuntimeServicesData memory, which the OS keeps accessible, and updates the CRC of the system
/// table.
#[test]
fn firmware_vendor_can_be_set() {
    let efi = setup();
    let vendor = "Vendor \u{2713}";
    efi.context().set_firmware_vendor(vendor).unwrap();

    let s = efi.system_table().firmware_vendor;
    let expected = utf16z(vendor);
    // SAFETY: FirmwareVendor points to a copy of `vendor`, which is NUL terminated.
    let copy = unsafe { core::slice::from_raw_parts(s, expected.len()) };
    assert_eq!(copy, expected);

    let start = s as u64;
    let end = start + (expected.len() * size_of::<Char16>()) as u64;
    assert_eq!(
        efi.memory_map().type_of(start..end),
        Some(EFI_RUNTIME_SERVICES_DATA)
    );
    // SAFETY: The system table pointer is valid.
    assert!(unsafe { table_crc_is_valid(efi.system_table_ptr().cast()) });
}

/// set_runtime_services_table() replaces the runtime services table pointer in the system table,
/// and updates the CRC of the system table.
#[test]
fn runtime_services_table_can_be_replaced() {
    let efi = setup();
    let original = efi.system_table().runtime_services;
    let replacement = Box::leak(Box::new([0u64; 32])).as_ptr();

    efi.context().set_runtime_services_table(replacement.cast());
    assert_eq!(
        efi.system_table().runtime_services as usize,
        replacement as usize
    );
    // SAFETY: The system table pointer is valid.
    assert!(unsafe { table_crc_is_valid(efi.system_table_ptr().cast()) });

    efi.context().set_runtime_services_table(original.cast());
    assert_eq!(efi.system_table().runtime_services, original);
    // SAFETY: The system table pointer is valid.
    assert!(unsafe { table_crc_is_valid(efi.system_table_ptr().cast()) });
}
