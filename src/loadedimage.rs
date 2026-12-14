// SPDX-License-Identifier: GPL-2.0
// Copyright 2022-2023 Google LLC
// Author: Ard Biesheuvel <ardb@google.com>

use crate::efi_system_table;
use crate::guid;
use crate::memmap;
use crate::new_handle;
use crate::EfiContext;
use crate::EfiProtocol;
use crate::PeImage;
use crate::ProtocolDb;
use crate::ProtocolOwner;
use crate::{memorytype::*, status::*, systemtable::*, Char16, Guid, Handle};

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::arch::naked_asm;
use core::cell::Cell;
use core::marker::PhantomPinned;
use core::ptr;

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: Guid = guid!(
    0x5B1B31A1,
    0x9562,
    0x11d2,
    [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]
);

pub const LINUX_EFI_LOADED_IMAGE_RAND_GUID: Guid = guid!(
    0xf5a37b6d,
    0x3344,
    0x42a5,
    [0xb6, 0xbb, 0x97, 0x86, 0x48, 0xc1, 0x89, 0x0a]
);

pub const EFI_LOADED_IMAGE_DEVICE_PATH_PROTOCOL_GUID: Guid = guid!(
    0xbc62157e,
    0x3e33,
    0x4fec,
    [0x99, 0x20, 0x2d, 0x3b, 0x36, 0xd7, 0x50, 0xdf]
);

const EFI_LOADED_IMAGE_PROTOCOL_REVISION: u32 = 0x1000;

type ImageUnload = extern "efiapi" fn(Handle) -> Status;

extern "efiapi" fn unload(_handle: Handle) -> Status {
    Status::EFI_UNSUPPORTED
}

#[repr(C)]
pub struct EfiLoadedImage {
    revision: u32,
    parent_handle: Handle,
    system_table: *const SystemTable,
    device_handle: Handle,
    file_path: *const (), //DevicePath,
    /// The stack pointer that start_image() recorded when entering the image, which Exit() uses
    /// to return from it. This is 0 whenever the image is not running.
    pub(crate) reserved: Cell<usize>,
    load_options_size: Cell<u32>,
    load_options: Cell<*const ()>,
    image_base: *const (),
    image_size: u64,
    image_code_type: EfiMemoryType,
    image_data_type: EfiMemoryType,
    unload: ImageUnload,

    ctx: &'static EfiContext,
    image_handle: Handle,
    entrypoint: *const u8,
    /// The copy of the device path that `file_path` points to, if any
    file_path_buf: Option<Box<[u8]>>,
    /// Whether the image has been started, which may only happen once
    started: Cell<bool>,
    /// The size of and the pointer to the exit data that the image passed to Exit(), if any, which
    /// StartImage() passes back to its caller
    pub(crate) exit_data: Cell<(usize, *mut Char16)>,
    // EFI images hold pointers to this instance, so it must not be moved, and references to it
    // must not be assumed to be unique
    pin: PhantomPinned,
}

// SAFETY: EfiLoadedImage instances are only accessed by the EFI runtime, and by the EFI images it
// starts. EFI boot services are single threaded, so sending them to another thread cannot result
// in data races.
unsafe impl Send for EfiLoadedImage {}

impl EfiProtocol for EfiLoadedImage {
    fn guid(&self) -> &'static Guid {
        &EFI_LOADED_IMAGE_PROTOCOL_GUID
    }
}

struct RandomizedImage;
impl EfiProtocol for RandomizedImage {
    fn guid(&self) -> &'static Guid {
        &LINUX_EFI_LOADED_IMAGE_RAND_GUID
    }
}

/// The loaded image device path protocol instance of an image loaded by LoadImage(), which carries
/// a copy of the device path that was passed to LoadImage(), if any.
pub(crate) struct LoadedImageDevicePath(pub(crate) Option<Box<[u8]>>);

impl EfiProtocol for LoadedImageDevicePath {
    fn as_proto_ptr(&self) -> *const () {
        self.0
            .as_ref()
            .map_or(ptr::null(), |dp| dp.as_ptr() as *const ())
    }

    fn guid(&self) -> &'static Guid {
        &EFI_LOADED_IMAGE_DEVICE_PATH_PROTOCOL_GUID
    }
}

pub struct LoadedImageData {
    pub image_handle: Handle,
    ctx: &'static EfiContext,
    load_options: Vec<u16>,
}

/// Describes where an image originates from, which is recorded in its loaded image protocol
#[derive(Default)]
pub(crate) struct ImageOrigin {
    /// The handle of the image that loaded the image, or 0 if it was loaded by the embedder
    pub(crate) parent: Handle,
    /// The handle of the device that the image was loaded from, or 0 if unknown
    pub(crate) device_handle: Handle,
    /// A copy of the device path of the image file relative to the device it was loaded from, if
    /// any
    pub(crate) file_path: Option<Box<[u8]>>,
}

/// Returns a pointer to the loaded image protocol instance of the image with handle `handle`, if
/// it is an image that was loaded by the EFI runtime. (Loaded image protocols installed by EFI
/// images are not EfiLoadedImage instances.) The instance remains valid until the image is
/// unloaded, which only happens to images that have not been started.
pub(crate) fn find_loaded_image(db: &ProtocolDb, handle: Handle) -> Option<*const EfiLoadedImage> {
    db.get(&(handle, EFI_LOADED_IMAGE_PROTOCOL_GUID))
        .filter(|p| p.owner == ProtocolOwner::Runtime)
        .map(|p| p.as_proto_ptr() as *const EfiLoadedImage)
}

impl LoadedImageData {
    pub(crate) fn new<'b>(
        ctx: &'static EfiContext,
        pe_image: &'b PeImage,
        code_type: EfiMemoryType,
        data_type: EfiMemoryType,
        randomized: bool,
        origin: ImageOrigin,
    ) -> Option<LoadedImageData> {
        let handle: Handle = new_handle();
        let file_path = origin
            .file_path
            .as_ref()
            .map_or(ptr::null(), |fp| fp.as_ptr() as *const ());
        let li = Box::pin(EfiLoadedImage {
            revision: EFI_LOADED_IMAGE_PROTOCOL_REVISION,
            parent_handle: origin.parent,
            system_table: efi_system_table(),
            device_handle: origin.device_handle,
            file_path,
            reserved: Cell::new(0),
            load_options_size: Cell::new(0),
            load_options: Cell::new(ptr::null()),
            image_base: pe_image.image_base(),
            image_size: pe_image.image_size(),
            image_code_type: code_type,
            image_data_type: data_type,
            unload: unload,

            ctx: ctx,
            image_handle: handle,
            entrypoint: pe_image.entry_point(),
            file_path_buf: origin.file_path,
            started: Cell::new(false),
            exit_data: Cell::new((0, ptr::null_mut())),
            pin: PhantomPinned,
        });

        ctx.install_pinned_protocol(handle, li, ProtocolOwner::Runtime)
            .ok()?;
        let lid = LoadedImageData {
            image_handle: handle,
            ctx: ctx,
            load_options: Vec::new(),
        };
        if randomized {
            // This can only fail if the protocol is already installed on this handle
            let _ = ctx.install_pinned_protocol(
                handle,
                Box::pin(RandomizedImage {}),
                ProtocolOwner::Runtime,
            );
        }
        Some(lid)
    }

    /// Invokes `f` on the loaded image protocol instance of the image, and returns the result,
    /// unless the image has been unloaded, in which case None is returned.
    fn with_loaded_image<R>(&self, f: impl FnOnce(&EfiLoadedImage) -> R) -> Option<R> {
        let li = find_loaded_image(&self.ctx.protocol_db.borrow(), self.image_handle)?;
        // SAFETY: `li` points to the pinned EfiLoadedImage that new() installed into the protocol
        // database as a runtime owned entry, which is only uninstalled when the image is unloaded.
        // This cannot happen while `f` runs: either `f` does not call into the EFI runtime, or it
        // starts the image, after which it can no longer be unloaded. Only shared references to
        // the instance are ever created, given that EFI images hold pointers to it too.
        Some(f(unsafe { &*li }))
    }
}

impl Drop for LoadedImageData {
    fn drop(&mut self) {
        // The load options are about to be freed
        self.with_loaded_image(|li| {
            li.load_options.set(ptr::null());
            li.load_options_size.set(0);
        });
    }
}

impl EfiLoadedImage {
    pub fn start_image(&self) -> Status {
        const EFI_STACK_SIZE: usize = 128 * 1024;

        // Images may only be started once. This also prevents an image that is running from being
        // started again, which would clobber the stack pointer that Exit() relies on to return
        // from it.
        if self.started.get() {
            return Status::EFI_INVALID_PARAMETER;
        }

        // Use the stack provided by the embedder, if any, or allocate one from the pool. An image
        // that is started by another image (e.g., a kernel started by an EFI zboot decompressor)
        // must not restart at the top of the embedder's stack, as the image that started it is
        // running on that stack, and its frames would be clobbered. Instead, it continues on the
        // current stack, below those frames, just like it would under a UEFI firmware.
        let (top, stack) = match self.ctx.image_stack_top() {
            Some(_) if self.ctx.current_image.get() != 0 => (ptr::null_mut(), None),
            Some(top) => (top, None),
            None => {
                let Ok(s) = self
                    .ctx
                    .memmap
                    .allocate_pool::<u8>(EfiMemoryType::EfiBootServicesData, EFI_STACK_SIZE)
                else {
                    return Status::EFI_OUT_OF_RESOURCES;
                };
                let s = s.as_ptr();
                // SAFETY: `s` points to a pool allocation of EFI_STACK_SIZE bytes, and so
                // offsetting it by EFI_STACK_SIZE produces a pointer to the end of that allocation.
                (unsafe { s.add(EFI_STACK_SIZE) }, Some(s))
            }
        };

        self.started.set(true);
        let previous = self.ctx.current_image.replace(self.image_handle);
        // SAFETY: `top` is either NULL, in which case the image runs on the current stack, below
        // the frames of the image that started it, or the 16 byte aligned top of a stack that is
        // not in use: either the one that the embedder provided via set_image_stack(), whose
        // safety contract guarantees this, or the end of a pool allocation of EFI_STACK_SIZE
        // bytes, which is 16 byte aligned as well. `entrypoint` points to the entry point of a
        // PE/COFF image that was loaded and relocated by PeLoader, which is called with the image
        // handle and system table pointer as arguments, as the UEFI spec requires. start_image()
        // records the stack pointer in `reserved`, so that Exit() can return from start_image()
        // via exit_image(), and clears it again when the image returns.
        let ret = start_image(
            self.image_handle,
            efi_system_table(),
            self.entrypoint as _,
            self.reserved.as_ptr(),
            top,
        );
        self.ctx.current_image.set(previous);
        if let Some(stack) = stack {
            self.ctx.memmap.free_pool(stack).ok();
        }
        ret
    }
}

impl LoadedImageData {
    pub fn set_load_options(&mut self, load_options: Vec<u16>) {
        self.load_options = load_options;

        let p = self.load_options.as_ptr() as *const ();
        let size = (self.load_options.len() * core::mem::size_of::<u16>()) as u32;
        self.with_loaded_image(|li| {
            li.load_options.set(p);
            li.load_options_size.set(size);
        });
    }

    pub fn start_image(&mut self) -> Status {
        // Images that have been unloaded no longer exist
        self.with_loaded_image(|li| li.start_image())
            .unwrap_or(Status::EFI_INVALID_PARAMETER)
    }
}

impl EfiContext {
    /// Unloads the image with handle `handle`, provided that it has not been started, by
    /// uninstalling the protocols that the EFI runtime installed onto the image handle, and freeing
    /// the memory occupied by the image. Returns EFI_INVALID_PARAMETER if `handle` is not the handle
    /// of an image loaded by the EFI runtime, and EFI_UNSUPPORTED if the image has been started.
    pub(crate) fn unload_image(&self, handle: Handle) -> Result<(), Status> {
        let mut db = self.protocol_db.borrow_mut();
        let li = find_loaded_image(&db, handle).ok_or(Status::EFI_INVALID_PARAMETER)?;
        // SAFETY: `li` points to the EfiLoadedImage instance of the image, which remains valid
        // until it is uninstalled below.
        let (started, base, size) =
            unsafe { ((*li).started.get(), (*li).image_base, (*li).image_size) };
        if started {
            return Err(Status::EFI_UNSUPPORTED);
        }

        // Uninstall the loaded image protocol, along with the other protocols that the EFI runtime
        // installed onto the image handle. Protocols installed by others are left alone.
        db.retain(|k, e| k.0 != handle || e.owner != ProtocolOwner::Runtime);
        drop(db);

        // Restore the permissions of the memory occupied by the image, which were changed when it
        // was loaded, and free it, unless the former fails.
        let pages = memmap::size_to_pages(size as usize);
        let range = base as usize..base as usize + (pages << EFI_PAGE_SHIFT);
        if self.restore_free_memory(&range) {
            // This cannot fail, given that the pages were allocated when the image was loaded
            self.memmap.free_pages(base as u64, pages).ok();
        }
        Ok(())
    }
}

/// Calls the image's entry point on the stack whose top is `stack`, or on the current stack
/// if `stack` is NULL, and records the original stack pointer in `sp_buffer`.
#[unsafe(naked)]
#[cfg_attr(target_arch = "x86_64", unsafe(export_name = "__efiloader_s0"))]
extern "C" fn start_image(
    image_handle: Handle,
    system_table: *const SystemTable,
    entrypoint: *const (),
    sp_buffer: *mut usize,
    stack: *mut u8,
) -> Status {
    #[cfg(target_arch = "aarch64")]
    naked_asm!(
        "paciasp                            ",  // also serves as the BTI landing pad
        "stp        x29, x30, [sp, #-112]!  ",
        "mov        x29, sp                 ",
        "stp        x19, x20, [sp, #16]     ",
        "stp        x21, x22, [sp, #32]     ",
        "stp        x23, x24, [sp, #48]     ",
        "stp        x25, x26, [sp, #64]     ",
        "stp        x27, x28, [sp, #80]     ",

	// The embedder may use x18, e.g., as the shadow call stack pointer, and
	// not all images leave it alone, even though UEFI does not permit them
	// to use it.
        "str        x18, [sp, #96]          ",

        "mov        x19, x3                 ",
        "str        x29, [x19]              ",  // store current SP in loadedimage protocol
        "cmp        x4, xzr                 ",
        "csel       x4, x4, x29, ne         ",  // stay on the current stack if no stack was provided
        "mov        sp, x4                  ",
        "blr        x2                      ",
        "mov        sp, x29                 ",  // switch back to our own stack
        "str        xzr, [x19]              ",  // wipe recorded SP value

        "ldp        x19, x20, [sp, #16]     ",
        "ldp        x21, x22, [sp, #32]     ",
        "ldp        x23, x24, [sp, #48]     ",
        "ldp        x25, x26, [sp, #64]     ",
        "ldp        x27, x28, [sp, #80]     ",
        "ldr        x18, [sp, #96]          ",
        "ldp        x29, x30, [sp], #112    ",
        "autiasp                            ",
        "ret                                ",
    );

    #[cfg(target_arch = "x86_64")]
    naked_asm!(
        "endbr64                            ",
        "push       r15                     ",
        "push       r14                     ",
        "push       r13                     ",
        "push       r12                     ",
        "push       rbp                     ",
        "push       rbx                     ",

        "mov        rbp, rdx                ",
        "mov        rbx, rcx                ",
        "mov        [rbx], rsp              ", // store current SP in loadedimage protocol

        "mov        rcx, rdi                ", // pass args using MS abi
        "mov        rdx, rsi                ",
        "test       r8, r8                  ", // stay on the current stack if no stack was provided
        "cmovnz     rsp, r8                 ",
        "and        rsp, -16                ",
        "sub        rsp, 0x20               ", // shadow space for the MS abi
        "call       rbp                     ",
        "mov        rsp, [rbx]              ", // switch back to our own stack

        "xor        ecx, ecx                ",
        "mov        [rbx], rcx              ", // wipe recorded SP value

        "pop        rbx                     ",
        "pop        rbp                     ",
        "pop        r12                     ",
        "pop        r13                     ",
        "pop        r14                     ",
        "pop        r15                     ",
        "ret                                ",
    );
}

#[unsafe(naked)]
#[cfg_attr(target_arch = "x86_64", unsafe(export_name = "__efiloader_s1"))]
pub(crate) extern "C" fn exit_image(status: Status, sp: usize) -> ! {
    #[cfg(target_arch = "aarch64")]
    naked_asm!(
        "bti        c                       ",
        "mov        sp, x1                  ",
        "ldp        x19, x20, [sp, #16]     ",
        "ldp        x21, x22, [sp, #32]     ",
        "ldp        x23, x24, [sp, #48]     ",
        "ldp        x25, x26, [sp, #64]     ",
        "ldp        x27, x28, [sp, #80]     ",
        "ldr        x18, [sp, #96]          ",
        "ldp        x29, x30, [sp], #112    ",
        "autiasp                            ",
        "ret                                ",
    );

    #[cfg(target_arch = "x86_64")]
    naked_asm!(
        "endbr64                            ",
        "mov        rax, rdi                ",
        "mov        rsp, rsi                ",
        "pop        rbx                     ",
        "pop        rbp                     ",
        "pop        r12                     ",
        "pop        r13                     ",
        "pop        r14                     ",
        "pop        r15                     ",
        "ret                                ",
    );
}
