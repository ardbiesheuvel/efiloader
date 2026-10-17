// SPDX-License-Identifier: GPL-2.0
// Copyright 2022-2023 Google LLC
// Author: Ard Biesheuvel <ardb@google.com>

	.section ".text", "ax", %progbits
	.globl	exit_image
exit_image:
	bti	c
	mov	sp, x1
	b	0f

	.globl	start_image
start_image:
	paciasp			// also serves as the BTI landing pad
	stp	x29, x30, [sp, #-112]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	stp	x21, x22, [sp, #32]
	stp	x23, x24, [sp, #48]
	stp	x25, x26, [sp, #64]
	stp	x27, x28, [sp, #80]

	// The embedder may use x18, e.g., as the shadow call stack pointer, and
	// not all images leave it alone, even though UEFI does not permit them
	// to use it.
	str	x18, [sp, #96]

	mov	x19, x3
	str	x29, [x19]	// store current SP in loadedimage protocol
	cbz	x4, 1f		// stay on the current stack if no stack was provided
	mov	sp, x4
1:	blr	x2
	mov	sp, x29		// switch back to our own stack
	str	xzr, [x19]	// wipe recorded SP value

0:	ldp	x19, x20, [sp, #16]
	ldp	x21, x22, [sp, #32]
	ldp	x23, x24, [sp, #48]
	ldp	x25, x26, [sp, #64]
	ldp	x27, x28, [sp, #80]
	ldr	x18, [sp, #96]
	ldp	x29, x30, [sp], #112
	autiasp
	ret
