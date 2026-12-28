// SPDX-License-Identifier: Apache-2.0
//! Private operation storage allocated before the common admission probes access.
use super::Operation;
use crate::{symmetric::memory::Credit, Error, Result};
use std::{
    ops::Deref,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

/// Only initialized cells leave this module. Callers continue to lock the same
/// standard mutex; poisoning, guard lifetimes and operation access are unchanged.
pub(in crate::advanced) struct OperationCell {
    operation: OnceLock<Mutex<Operation>>,
    // A reader selects a cell without nesting its mutex under the ledger.
    ticket: AtomicU64,
    diagnostic: OnceLock<Option<crate::owners::Lease>>,
    /// Armed at the native login boundary. Its lifetime follows the operation,
    /// including cases in which Fe11 diagnoses an error after native success.
    pub(in crate::advanced) context_key: crate::session::ContextKeyBinding,
    // Drop the operation and its resources before releasing storage credit.
    _credit: Option<Credit>,
}
impl Deref for OperationCell {
    type Target = Mutex<Operation>;

    fn deref(&self) -> &Self::Target {
        self.operation
            .get()
            .expect("published operation is initialized")
    }
}
/// Publish at the same boundary that serializes writes to the operation.
/// Reading a projection does not acquire this guard. The underlying mutex
/// still decides poisoning, exclusion and the lifetime of native buffers.
pub(in crate::advanced) struct OperationGuard<'a> {
    inner: std::sync::MutexGuard<'a, Operation>,
    cell: &'a OperationCell,
}
impl Deref for OperationGuard<'_> {
    type Target = Operation;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl std::ops::DerefMut for OperationGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        if let Some(Some(owner)) = self.cell.diagnostic.get() {
            let state = if std::thread::panicking() {
                crate::OwnerState::Unknown
            } else if self.inner.execution_incomplete() || self.inner.uncancellable_retained() {
                crate::OwnerState::TerminationUnproven
            } else {
                crate::OwnerState::Occupied
            };
            owner.operation_state(state);
            self.inner._token.link_operation(owner);
        }
    }
}
impl OperationCell {
    pub(in crate::advanced) fn lock(&self) -> std::sync::LockResult<OperationGuard<'_>> {
        match self.deref().lock() {
            Ok(inner) => Ok(OperationGuard { inner, cell: self }),
            Err(e) => Err(std::sync::PoisonError::new(OperationGuard {
                inner: e.into_inner(),
                cell: self,
            })),
        }
    }
    pub(in crate::advanced) fn enter_operation(&self) -> Option<crate::owners::scope::Scope> {
        let owner = self.diagnostic.get()?.as_ref()?;
        Some(crate::owners::enter(owner.origin()?))
    }
    pub(super) fn conflict(&self, reason: crate::BusyReason) -> Error {
        match self.diagnostic.get().and_then(Option::as_ref) {
            Some(owner) => {
                let mut evidence = owner.conflict();
                evidence.classify(reason);
                Error::Busy(reason, evidence)
            }
            None => Error::busy(reason),
        }
    }
    pub(super) fn ticket(&self) -> u64 {
        self.ticket.load(Ordering::Acquire)
    }

    pub(super) fn publish_ticket(&self, id: u64) {
        // The initial prepared cell is empty, or native replacement has
        // already terminated the old operation in this cell.
        self.context_key.retire();
        let old = self.ticket.swap(id, Ordering::AcqRel);
        if old != id {
            if old == 0 {
                if let Some(credit) = &self._credit {
                    let _ = self
                        .diagnostic
                        .set(Some(credit.budget().index.operation(id)));
                }
            } else if let Some(Some(holder)) = self.diagnostic.get() {
                holder.replace_operation(id);
            }
            if let (Some(Some(owner)), Some(credit)) = (self.diagnostic.get(), &self._credit) {
                credit.link_operation(owner);
            }
        }
    }

    // Called while this exact installed cell is locked and retained by its
    // ledger. Count only storage here; the locked operation visits its payload.
    pub(in crate::advanced) fn retain_storage(
        &self,
        retained: &mut crate::symmetric::memory::RetainedBytes,
    ) -> Result<()> {
        crate::symmetric::memory::RetainedStorage::retain_credits(&self._credit, retained)
    }

    /// Existing installation routes retain their previous allocation boundary.
    /// Grouped common-start uses PreparedOperation instead, without this call.
    pub(super) fn ready(operation: Operation, index: &Arc<crate::owners::Index>) -> Arc<Self> {
        let owner = index.operation(operation.id);
        operation._token.link_operation(&owner);
        Arc::new(Self {
            ticket: AtomicU64::new(operation.id),
            diagnostic: OnceLock::from(Some(owner)),
            context_key: Default::default(),
            operation: OnceLock::from(Mutex::new(operation)),
            _credit: None,
        })
    }
}

/// The Arc is neither cloned nor exposed while empty. Abandoning preparation
/// releases only storage; no native operation or token lease has entered it.
pub(in crate::advanced) struct PreparedOperation(Arc<OperationCell>);
impl PreparedOperation {
    /// Admission already charges its own inline representation and its children.
    /// Charge only the remaining cell payload and Arc counters here, as for the
    /// other prepared Arc owners. This is not an allocator/RSS upper bound.
    pub(in crate::advanced) fn allocation_bytes() -> Result<usize> {
        std::mem::size_of::<OperationCell>()
            .checked_add(2 * std::mem::size_of::<usize>())
            .and_then(|bytes| {
                bytes.checked_sub(std::mem::size_of::<super::super::admission::Admission>())
            })
            .ok_or(Error::rejected(crate::RejectionReason::OperationOwnership(
                crate::OperationOwnershipRejection::OperationPublicationStorageSize,
            )))
    }

    pub(in crate::advanced) fn from_prepaid(prepaid: &mut Credit) -> Result<Self> {
        let credit = prepaid.split(Self::allocation_bytes()?)?;
        Ok(Self(Arc::new(OperationCell {
            operation: OnceLock::new(),
            ticket: AtomicU64::new(0),
            diagnostic: OnceLock::new(),
            context_key: Default::default(),
            _credit: Some(credit),
        })))
    }

    pub(super) fn check(&mut self) -> Result<()> {
        let cell = Arc::get_mut(&mut self.0).ok_or(Error::rejected(
            crate::RejectionReason::OperationOwnership(
                crate::OperationOwnershipRejection::SharedUnboundOperationStorage,
            ),
        ))?;
        if cell.operation.get().is_some() {
            return Err(Error::rejected(crate::RejectionReason::OperationOwnership(
                crate::OperationOwnershipRejection::OperationStorageAlreadyInitialized,
            )));
        }
        Ok(())
    }

    /// Ledger calls this only after check and all fallible publication checks.
    /// The sole private Arc excludes a concurrent initializer, so set cannot
    /// block or refuse. OnceLock stores the mutex inline without allocation.
    pub(super) fn finish(self, operation: Operation) -> Arc<OperationCell> {
        self.0.publish_ticket(operation.id);
        if let Some(Some(owner)) = self.0.diagnostic.get() {
            operation._token.link_operation(owner);
        }
        if self.0.operation.set(Mutex::new(operation)).is_err() {
            unreachable!("checked private operation storage is empty");
        }
        self.0
    }
}
