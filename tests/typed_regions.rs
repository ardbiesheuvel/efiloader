// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for MemoryMap::declare_typed_region(), which embedders use to describe regions of other
//! types than the memory that the EFI runtime allocates from and runtime regions in the EFI memory
//! map. These live in a separate test binary, given that the regions must be declared before the
//! EFI runtime is initialized.

mod common;
use common::*;

use core::ops::Range;
use efiloader::memorytype::{EFI_MEMORY_UC, EFI_MEMORY_WB, EfiMemoryType};

// The regions are only described in the memory map, and never accessed, and so they may cover any
// addresses that do not conflict with system RAM.
const RESERVED: Range<usize> = 0x8000_0000..0x8001_0000;
const MMIO: Range<usize> = 0x9000_0000..0x9000_1000;
const CONVENTIONAL: Range<usize> = 0xa000_0000..0xa000_1000;

fn setup_regions() -> Efi {
    setup_with(
        |memmap| {
            memmap
                .declare_typed_region(
                    &RESERVED,
                    EfiMemoryType::EfiReservedEfiMemoryType,
                    EFI_MEMORY_WB,
                )
                .expect("failed to declare a reserved region");
            memmap
                .declare_typed_region(&MMIO, EfiMemoryType::EfiMemoryMappedIO, EFI_MEMORY_UC)
                .expect("failed to declare an MMIO region");
        },
        Mapper,
        None::<NoRandom>,
    )
}

fn as_u64(range: &Range<usize>) -> Range<u64> {
    range.start as u64..range.end as u64
}

/// The regions appear in the memory map that GetMemoryMap() returns, with the type and attributes
/// that the embedder declared them with.
#[test]
fn typed_regions_appear_in_the_memory_map() {
    let efi = setup_regions();
    let ram = efi.ram();
    for range in [&RESERVED, &MMIO] {
        assert!(as_u64(range).end <= ram.start || ram.end <= as_u64(range).start);
    }

    let map = efi.memory_map();
    for (range, memory_type, attr) in [
        (&RESERVED, EFI_RESERVED_MEMORY_TYPE, EFI_MEMORY_WB),
        (&MMIO, EFI_MEMORY_MAPPED_IO, EFI_MEMORY_UC),
    ] {
        assert_eq!(map.type_of(as_u64(range)), Some(memory_type));
        let d = map
            .descriptors
            .iter()
            .find(|d| d.start() == range.start as u64)
            .unwrap();
        assert_eq!(d.end(), range.end as u64);
        assert_eq!(d.attribute, attr);
    }
}

/// Regions cannot be declared as EfiConventionalMemory, i.e., as memory that the EFI runtime may
/// allocate from, which declare_memory_region() is for, and cannot overlap with regions that have
/// already been declared.
#[test]
fn typed_regions_must_not_be_conventional_memory_or_overlap() {
    let memmap = efiloader::memmap::MemoryMap::new();

    assert!(
        memmap
            .declare_typed_region(
                &CONVENTIONAL,
                EfiMemoryType::EfiConventionalMemory,
                EFI_MEMORY_WB
            )
            .is_err()
    );

    memmap
        .declare_typed_region(
            &RESERVED,
            EfiMemoryType::EfiReservedEfiMemoryType,
            EFI_MEMORY_WB,
        )
        .unwrap();
    let overlapping = RESERVED.start + 0x1000..RESERVED.end + 0x1000;
    assert!(
        memmap
            .declare_typed_region(&overlapping, EfiMemoryType::EfiLoaderData, EFI_MEMORY_WB)
            .is_err()
    );
}
