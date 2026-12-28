// SPDX-License-Identifier: Apache-2.0
//! Establish the root account before opening a module or copying an
//! initialization graph. The index has the same lifetime as this account.
//! A credit pointing back to the root here would create a reference cycle.
use super::*;
use crate::owners::Index;

impl Budget {
    pub(crate) fn new(limits: SymmetricLimits) -> Result<Self> {
        Self::with_index(limits, 0, Some(0))
    }

    pub(crate) fn with_index(
        limits: SymmetricLimits,
        sessions: usize,
        slots: Option<usize>,
    ) -> Result<Self> {
        let maximum = limits.maximum_buffer_bytes;
        let index = Index::new(sessions, slots, maximum);
        let floor = index.bytes;
        if floor > maximum {
            return Err(Error::ResourceLimitExceeded {
                resource: crate::ResourceKind::SymmetricByteBudget,
                requested: floor,
                limit: maximum,
                refusal: crate::ResourceRefusal::intrinsic(crate::OwnerCategory::Memory),
            });
        }
        Ok(Self {
            maximum,
            used: AtomicUsize::new(floor),
            resident: AtomicUsize::new(floor),
            wake: Arc::new(Wake::default()),
            index,
            parent: None,
            footprint_sequence: Mutex::new(0),
            last_footprint: AtomicU64::new(0),
            _storage: None,
        })
    }
}

impl Credit {
    pub(crate) fn link_operation(&self, owner: &crate::owners::Lease) {
        self.diagnostic.link_operation(&self.budget.index, owner)
    }
}
impl crate::owners::sealed::Sealed for Credit {}
impl crate::ResourceIdentity for Credit {
    fn resource_owner_id(&self) -> Option<crate::OwnerId> {
        self.diagnostic.id(&self.budget.index)
    }
}

impl crate::owners::sealed::Sealed for Buffer {}
impl crate::ResourceIdentity for Buffer {
    fn resource_owner_id(&self) -> Option<crate::OwnerId> {
        crate::ResourceIdentity::resource_owner_id(&self._credit)
    }
}

impl Buffer {
    pub(crate) fn publish_output(&mut self) {
        self._credit.publish_output();
    }
}
