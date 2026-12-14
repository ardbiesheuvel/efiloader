// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Google LLC

//! The entry points of the assembler helpers that switch stacks, as opaque, untyped symbols.
//!
//! Tools that validate the stack usage of each function cannot follow these helpers, e.g.,
//! objtool, which the Linux kernel uses on x86_64. These symbols permit embedders to refer to the
//! helpers from assembler, using `sym` operands, e.g., to exempt them from such validation, but
//! they cannot be called. Embedders are expected to use the
//! [`stack_switching_symbols`](crate::stack_switching_symbols) macro, which enumerates them,
//! rather than to refer to them individually.

/// An opaque type for symbols that have no meaningful Rust type
#[repr(C)]
pub struct Symbol([u8; 0]);

unsafe extern "C" {
    #[link_name = "__efiloader_s0"]
    pub safe static S0: Symbol;

    #[link_name = "__efiloader_s1"]
    pub safe static S1: Symbol;
}
