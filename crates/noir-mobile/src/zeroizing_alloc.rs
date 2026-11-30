//! A zeroing-on-free global allocator: best-effort defence in depth.
//!
//! Every heap block Rust frees -- serialized secret bytes, uniffi's `RustBuffer`, intermediate values -- is
//! overwritten with zeros before it goes back to the system, so a secret is less likely to be read out of freed
//! memory.
//!
//! It **cannot** cover: copies Swift made into `Data`, temporaries on the stack and in registers, or pages the
//! system swapped to disk. Those need the caller's help: zero `Data` as soon as it is done, and keep secrets in
//! memory for as short a time as possible.

use std::alloc::{GlobalAlloc, Layout};
use zeroize::Zeroize;

/// Wrap any allocator, zeroing before `dealloc` and before `realloc` releases the old block.
pub struct ZeroizingAlloc<A: GlobalAlloc>(pub A);

unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroizingAlloc<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // The writes survive optimisation: zeroize uses volatile writes.
        core::slice::from_raw_parts_mut(ptr, layout.size()).zeroize();
        self.0.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Not the underlying `realloc`: it may move in place without clearing the old block. Allocate, copy, then
        // zero and free instead.
        let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
        let new_ptr = self.0.alloc(new_layout);
        if !new_ptr.is_null() {
            core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Probe recording whether a block was all zeros when it went back to the underlying allocator.
    struct Probe {
        freed: AtomicUsize,
        freed_dirty: AtomicUsize,
    }

    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            System.alloc(l)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let s = core::slice::from_raw_parts(p, l.size());
            self.freed.fetch_add(1, Ordering::SeqCst);
            if s.iter().any(|b| *b != 0) {
                self.freed_dirty.fetch_add(1, Ordering::SeqCst);
            }
            System.dealloc(p, l)
        }
    }

    #[test]
    fn dealloc_hands_zeroed_memory_to_the_inner_allocator() {
        let a = ZeroizingAlloc(Probe { freed: AtomicUsize::new(0), freed_dirty: AtomicUsize::new(0) });
        let l = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            core::ptr::write_bytes(p, 0xAA, 64);
            a.dealloc(p, l);
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 1);
        assert_eq!(a.0.freed_dirty.load(Ordering::SeqCst), 0, "memory must be zero when freed");
    }

    #[test]
    fn realloc_zeroes_the_old_block_and_keeps_contents() {
        let a = ZeroizingAlloc(Probe { freed: AtomicUsize::new(0), freed_dirty: AtomicUsize::new(0) });
        let l = Layout::from_size_align(32, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            core::ptr::write_bytes(p, 0x5C, 32);
            let q = a.realloc(p, l, 128);
            assert!(core::slice::from_raw_parts(q, 32).iter().all(|b| *b == 0x5C), "contents preserved");
            a.dealloc(q, Layout::from_size_align(128, 8).unwrap());
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 2);
        assert_eq!(a.0.freed_dirty.load(Ordering::SeqCst), 0);
    }
}
