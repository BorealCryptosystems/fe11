// SPDX-License-Identifier: Apache-2.0
//! Returned call storage, detached from coordination guards without allocation.
use super::*;
use crate::allocation::native::NativeAllocation;
pub(crate) mod observations;
use std::sync::{atomic::AtomicBool, Mutex};

/// Native execution and memory lifetime are independent. A returned boundary
/// anomaly permits explicit native cleanup but never release of its graph.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lifetime {
    UntilClose,
    Quarantined,
    Pending,
}
impl Lifetime {
    fn release_after_close(self, objects: &RetainedObjects) -> bool {
        self == Self::UntilClose && !objects.is_quarantined()
    }
}

struct Retention {
    objects: Arc<RetainedObjects>,
    _image: Arc<crate::native::image::LoadedImage>,
    lifetime: Lifetime,
}

/// Metadata shares the allocation with native data but is never exposed to C.
/// Retained links project only these disjoint fields, without borrowing value.
/// Field order keeps the image alive while the value destructor runs.
pub(crate) struct Stored<T> {
    value: T,
    retention: Option<Retention>,
    next: Link,
}
impl<T> Stored<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            value,
            retention: None,
            next: Link::EMPTY,
        }
    }
    pub(crate) const fn overhead() -> usize {
        // Includes the actual Rust padding of the complete allocation.
        std::mem::size_of::<Self>() - std::mem::size_of::<T>()
    }
    /// # Safety
    /// storage must point to this live single-element allocation. The returned
    /// address does not itself authorize access while the payload is lent.
    pub(crate) unsafe fn value_pointer(storage: *mut [Self; 1]) -> *mut T {
        // SAFETY: array element zero is a live Self; this projects an address,
        // not a reference to either the array or the enclosing record.
        unsafe { std::ptr::addr_of_mut!((*storage.cast::<Self>()).value) }
    }
    pub(crate) fn into_inner(self) -> T {
        assert!(self.retention.is_none() && self.next.is_empty());
        self.value
    }
}

/// Two pointer-sized words, with no Option discriminant and no owning Drop.
/// A lost ledger cannot prove native completion, so only release destroys data.
#[repr(C)]
struct Link {
    allocation: *mut (),
    operations: Option<&'static LinkOperations>,
}
struct LinkOperations {
    retention: unsafe fn(*mut ()) -> *const Retention,
    next: unsafe fn(*mut ()) -> *const Link,
    take_next: unsafe fn(*mut ()) -> Link,
    release: unsafe fn(*mut ()),
}
// SAFETY: nonempty links are constructed only for T: Send and move uniquely.
// Retention is also Send, checked below; next links obey the same invariant.
// Chain's mutex serializes metadata access; native code cannot address it.
unsafe impl Send for Link {}

// Keep metadata subject to the Send requirement even after erasing the payload.
const _: fn() = || {
    fn require_send<T: Send>() {}
    require_send::<Retention>();
};

impl<T: Send + 'static> Stored<T> {
    const LINK_OPERATIONS: LinkOperations = LinkOperations {
        retention: Self::retained_metadata,
        next: Self::next_link,
        take_next: Self::detach_next,
        release: Self::release_allocation,
    };

    unsafe fn retained_metadata(pointer: *mut ()) -> *const Retention {
        // SAFETY: Link pairs this exact allocation type with its function table.
        // Only the initialized metadata field is borrowed, never value/Stored.
        unsafe {
            (&*std::ptr::addr_of!((*pointer.cast::<Self>()).retention))
                .as_ref()
                .expect("retained call metadata") as *const Retention
        }
    }
    unsafe fn next_link(pointer: *mut ()) -> *const Link {
        // SAFETY: this projects the disjoint next field without a payload borrow.
        unsafe { std::ptr::addr_of!((*pointer.cast::<Self>()).next) }
    }
    unsafe fn detach_next(pointer: *mut ()) -> Link {
        // SAFETY: the unique chain owner has exclusive metadata access. Replacing
        // only next leaves value and retention at their original addresses.
        unsafe { std::ptr::addr_of_mut!((*pointer.cast::<Self>()).next).replace(Link::EMPTY) }
    }
    unsafe fn release_allocation(pointer: *mut ()) {
        // SAFETY: the caller proved native termination and detached next. This
        // pointer owns the original boxed array. Drop runs value before retention.
        unsafe { drop(Box::from_raw(pointer.cast::<[Self; 1]>())) };
    }
}
impl Link {
    const EMPTY: Self = Self {
        allocation: std::ptr::null_mut(),
        operations: None,
    };

    fn new<T: Send + 'static>(allocation: NativeAllocation<[Stored<T>; 1]>) -> Self {
        Self {
            allocation: allocation.into_raw().cast(),
            operations: Some(&Stored::<T>::LINK_OPERATIONS),
        }
    }
    fn is_empty(&self) -> bool {
        self.allocation.is_null()
    }
    fn retention(&self) -> &Retention {
        let operations = self.operations.expect("nonempty retained link");
        // SAFETY: the table belongs to this allocation and exposes only metadata.
        unsafe { &*(operations.retention)(self.allocation) }
    }
    fn next(&self) -> &Self {
        let operations = self.operations.expect("nonempty retained link");
        // SAFETY: chain ownership/locking keeps the next metadata field alive.
        unsafe { &*(operations.next)(self.allocation) }
    }
    fn take_next(&mut self) -> Self {
        let operations = self.operations.expect("nonempty retained link");
        // SAFETY: this unique link can detach its metadata without touching T.
        unsafe { (operations.take_next)(self.allocation) }
    }
    /// # Safety
    /// Native termination must be established, the retention policy must permit
    /// destruction, and next must already be detached from this record.
    unsafe fn release(self) {
        let operations = self.operations.expect("nonempty retained link");
        // SAFETY: the caller supplies the termination/policy proof. Consuming
        // the link transfers its sole allocation owner to the matching destructor.
        unsafe { (operations.release)(self.allocation) };
    }
}
impl Default for Link {
    fn default() -> Self {
        Self::EMPTY
    }
}

#[derive(Default)]
struct Chain {
    head: Link,
}
impl Chain {
    fn pop(&mut self) -> Option<Link> {
        if self.head.is_empty() {
            return None;
        }
        let mut head = std::mem::take(&mut self.head);
        self.head = head.take_next();
        Some(head)
    }
}
impl Drop for Chain {
    fn drop(&mut self) {
        // Losing the Rust ledger is not proof of native termination. Detach
        // iteratively; Link has no freeing Drop, so every payload stays owned
        // by its abandoned raw pointer rather than being destroyed recursively.
        while self.pop().is_some() {}
    }
}

#[derive(Default)]
pub(crate) struct Ledger {
    calls: Mutex<Chain>,
    // Resident frames and handle-only calls need an execution receipt even
    // when no borrowed call storage is appended to the retained chain.
    pending_execution: AtomicBool,
    pub(crate) observations: observations::Registry,
}
pub(crate) struct ClosedFrames {
    calls: Chain,
    _observations: observations::ClosedObservations,
}
impl Drop for ClosedFrames {
    fn drop(&mut self) {
        // Every link is detached before a destructor; a quarantined child
        // cannot accidentally retain or recursively destroy a sibling chain.
        while let Some(record) = self.calls.pop() {
            let retention = record.retention();
            if retention.lifetime.release_after_close(&retention.objects) {
                // SAFETY: ClosedFrames is detached only with the session-close
                // proof; the retained policy permits release and pop cleared next.
                unsafe { record.release() };
            }
            // Otherwise the non-dropping link conservatively retains its graph.
        }
    }
}
impl Ledger {
    /// Called with this session possessed. Empty coordination cells do not lend
    /// native memory; any retained frame or observation owner does.
    pub(crate) fn is_empty_for_close(&self) -> Result<bool> {
        if self.pending_execution.load(Ordering::Acquire)
            || !self
                .calls
                .lock()
                .map_err(|_| Error::Poisoned)?
                .head
                .is_empty()
        {
            return Ok(false);
        }
        self.observations.is_empty_for_close()
    }

    /// No synchronous recovery path can prove completion of these unexpected
    /// pending returns. Withdrawal alone must not authorize native cleanup.
    pub(crate) fn mark_pending_call(&self) {
        self.pending_execution.store(true, Ordering::Release);
    }

    pub(crate) fn has_pending_call(&self) -> bool {
        if self.pending_execution.load(Ordering::Acquire) {
            return true;
        }
        let calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        let mut current = &calls.head;
        while !current.is_empty() {
            if current.retention().lifetime == Lifetime::Pending {
                return true;
            }
            current = current.next();
        }
        false
    }
    pub(crate) fn release_closed(&self) {
        drop(self.take_closed());
    }
    /// Detach under possession, destroy only after the coordination guards.
    pub(crate) fn take_closed(&self) -> ClosedFrames {
        ClosedFrames {
            calls: std::mem::take(&mut *self.calls.lock().unwrap_or_else(|e| e.into_inner())),
            _observations: self.observations.take_closed(),
        }
    }
}

/// Exact Entry identity only; no per-ticket allocation or ledger capacity.
pub(crate) struct Ticket {
    entry: Arc<SessionEntry>,
}
impl Ticket {
    pub(super) fn reserve(entry: Arc<SessionEntry>) -> Result<Self> {
        // Preserve the pre-dispatch poison check without allocating a slot.
        drop(entry.recovery.calls.lock().map_err(|_| Error::Poisoned)?);
        Ok(Self { entry })
    }
    pub(crate) fn retain<T: Send + 'static, G>(
        self,
        data: NativeAllocation<[Stored<T>; 1]>,
        access: &SessionAccess<'_, G>,
        lifetime: Lifetime,
    ) {
        self.entry.poisoned.store(true, Ordering::Release);
        access
            .guards
            .recovery_required
            .store(true, Ordering::Release);
        let objects = access.retained_protections();
        if lifetime != Lifetime::UntilClose {
            objects.quarantine();
        }
        let pointer = data.as_ptr().cast::<Stored<T>>();
        // SAFETY: only Rust owns retention/next; native extents cover value and
        // its referents, never these metadata fields. No Stored reference forms.
        let (retention, next) = unsafe {
            (
                &mut *std::ptr::addr_of_mut!((*pointer).retention),
                &mut *std::ptr::addr_of_mut!((*pointer).next),
            )
        };
        if retention.is_some() || !next.is_empty() {
            // A duplicate transfer cannot replace or free live native storage.
            std::mem::forget(data);
            access.native.mark_uncertain();
        } else {
            *retention = Some(Retention {
                objects,
                _image: access.native.image.clone(),
                lifetime,
            });
            let mut calls = self
                .entry
                .recovery
                .calls
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *next = std::mem::take(&mut calls.head);
            calls.head = Link::new(data);
        }
        // No recovery leaf or admission Wake is held during notification.
        self.entry.snapshot.notify_admission();
    }
}
