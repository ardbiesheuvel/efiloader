// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! Tests for stack_switching_symbols!(), which enumerates the opaque, untyped symbols of the
//! assembler helpers that switch stacks.

#![cfg(target_arch = "x86_64")]

macro_rules! quad {
    ($sym:path) => {
        ".quad {}"
    };
}

// Refer to the symbols from assembler, like embedders would, e.g., to exempt the helpers from
// objtool's stack validation in the Linux kernel.
macro_rules! asm_list {
    ($($sym:path),* $(,)?) => {
        core::arch::global_asm!(
            ".pushsection .data.efiloader_symbols_test, \"aw\"",
            ".balign 8",
            ".globl efiloader_symbols_test",
            "efiloader_symbols_test:",
            $(quad!($sym),)*
            ".popsection",
            $(sym $sym,)*
        );
    };
}

efiloader::stack_switching_symbols!(asm_list);

macro_rules! addresses_of {
    ($($sym:path),* $(,)?) => {
        [$(&raw const $sym as usize),*]
    };
}

unsafe extern "C" {
    safe static efiloader_symbols_test: [usize; 2];
}

/// The enumerated symbols resolve to the same addresses when referred to from assembler and from
/// Rust, i.e., to the entry points of the helpers, which start with an ENDBR64 instruction.
#[test]
fn symbols_resolve_to_the_helpers() {
    let addresses: [usize; 2] = efiloader::stack_switching_symbols!(addresses_of);

    assert_eq!(efiloader_symbols_test, addresses);
    assert_ne!(addresses[0], addresses[1]);
    for entry in addresses {
        // SAFETY: the code of the helpers is mapped readable
        let insn = unsafe { (entry as *const [u8; 4]).read() };
        assert_eq!(insn, [0xf3, 0x0f, 0x1e, 0xfa]);
    }
}
