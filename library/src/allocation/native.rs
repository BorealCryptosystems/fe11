// SPDX-License-Identifier: Apache-2.0
//! Allocation ownership that can move without borrowing a native pointee.
use std::{mem::ManuallyDrop, ptr::NonNull};

/// Owns the original Box allocation, including slice or trait-object metadata.
/// Protocol owners must retain or forget this holder while native access may
/// continue. Dropping it requires that the allocation is no longer lent; this
/// is a lifetime obligation, separate from native execution having completed.
/// No Deref is provided: references require an explicit proof at each caller.
#[repr(transparent)]
pub(crate) struct NativeAllocation<T: ?Sized>(NonNull<T>);

// SAFETY: construction owns a Box<T>; transfer moves only its raw pointer.
// T: Send permits destruction on the receiving thread. Protocol owners guard
// native access independently. NonNull deliberately prevents automatic Sync.
unsafe impl<T: ?Sized + Send> Send for NativeAllocation<T> {}

impl<T: ?Sized> NativeAllocation<T> {
    pub(crate) fn from_box(value: Box<T>) -> Self {
        // SAFETY: Box::into_raw is nonnull and preserves its allocation metadata,
        // including alignment for a zero-sized value. Ownership transfers once.
        Self(unsafe { NonNull::new_unchecked(Box::into_raw(value)) })
    }

    pub(crate) fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }

    /// Transfer ownership without accessing or deallocating the pointee.
    pub(crate) fn into_raw(self) -> *mut T {
        let owner = ManuallyDrop::new(self);
        owner.0.as_ptr()
    }

    /// # Safety
    /// No native access may conflict with the shared reference's entire lifetime.
    pub(crate) unsafe fn as_ref(&self) -> &T {
        // SAFETY: the caller proves the shared borrow is permitted.
        unsafe { self.0.as_ref() }
    }

    /// # Safety
    /// The caller must have exclusive access to the pointee for this borrow.
    pub(crate) unsafe fn as_mut(&mut self) -> &mut T {
        // SAFETY: the caller proves exclusive access; the allocation remains live.
        unsafe { self.0.as_mut() }
    }

    /// # Safety
    /// Native access to this allocation must have ended. Referents in separate
    /// allocations may remain lent only when their own holders preserve them.
    pub(crate) unsafe fn into_box(self) -> Box<T> {
        // SAFETY: the pointer originated from this exact Box type and allocator;
        // into_raw disarms this owner before the sole Box is reconstructed.
        unsafe { Box::from_raw(self.into_raw()) }
    }
}

impl<T: Send + 'static> NativeAllocation<T> {
    /// Erase the pointee type without recreating exclusive access to its bytes.
    pub(crate) fn erase(self) -> NativeAllocation<dyn Send> {
        let pointer: *mut dyn Send = self.into_raw();
        // SAFETY: unsizing preserves the data pointer and installs T's vtable.
        // The consumed source cannot drop; the destination owns that same Box.
        NativeAllocation(unsafe { NonNull::new_unchecked(pointer) })
    }
}

impl<T: ?Sized> Drop for NativeAllocation<T> {
    fn drop(&mut self) {
        // SAFETY: the protocol owner permits Drop only before a loan or after
        // restitution. The pointer and metadata retain the original Box layout.
        unsafe { drop(Box::from_raw(self.0.as_ptr())) };
    }
}
