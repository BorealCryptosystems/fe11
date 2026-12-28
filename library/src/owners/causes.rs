// SPDX-License-Identifier: Apache-2.0
//! Read-only traversal of failures. The stack belongs to the iterator.
use super::*;
use crate::{AttributeAdmissionFailure, BusyReason, Error, RejectionReason};

/// What the direct error establishes about its diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticState {
    /// A local observation is attached.
    Present,
    /// A local observation was unavailable.
    Unavailable,
    /// The authoritative lock was poisoned.
    Poisoned,
    /// No direct resource decision.
    NotApplicable,
}
impl Error {
    /// Direct observation only. Use resource_causes to visit composite failures.
    pub fn resource_refusal(&self) -> Option<&ResourceRefusal> {
        match self {
            Self::Busy(_, r) | Self::ResourceLimitExceeded { refusal: r, .. } => Some(r),
            Self::Rejected(_, r) | Self::AdmissionDeadline(r) | Self::AdmissionCancelled(r) => {
                r.as_ref()
            }
            _ => None,
        }
    }
    /// Direct transient reason, independent of ownership evidence.
    pub fn busy_reason(&self) -> Option<BusyReason> {
        if let Self::Busy(b, _) = self {
            Some(*b)
        } else {
            None
        }
    }
    /// Direct local rejection.
    pub fn rejection_reason(&self) -> Option<RejectionReason> {
        if let Self::Rejected(r, _) = self {
            Some(*r)
        } else {
            None
        }
    }
    /// Availability of a direct observation.
    pub fn resource_diagnostic_state(&self) -> DiagnosticState {
        match self.resource_refusal() {
            Some(r)
                if (r.domain.is_some() && r.relation != OwnerRelation::Unknown)
                    || r.class == RefusalClass::IntrinsicLimit =>
            {
                DiagnosticState::Present
            }
            Some(_) => DiagnosticState::Unavailable,
            None if matches!(self, Self::Poisoned) => DiagnosticState::Poisoned,
            None => DiagnosticState::NotApplicable,
        }
    }
    /// Visit nested observations, operation before cleanup.
    pub fn resource_causes(&self) -> ResourceCauses<'_> {
        ResourceCauses {
            stack: [None; 16],
            next: Some((self, 1)),
            len: 0,
        }
    }
}
impl AttributeAdmissionFailure {
    /// Evidence retained after an attribute call has already taken place.
    pub fn resource_refusal(&self) -> Option<&ResourceRefusal> {
        match self {
            Self::Busy(_, r) | Self::ResourceLimitExceeded { refusal: r, .. } => Some(r),
            Self::Deadline(r) | Self::Cancelled(r) => r.as_ref(),
        }
    }
    /// The reason before conversion to an interrupted read.
    pub fn busy_reason(&self) -> Option<BusyReason> {
        if let Self::Busy(b, _) = self {
            Some(*b)
        } else {
            None
        }
    }
}
/// One result of a bounded depth-first inspection.
#[derive(Clone, Copy, Debug)]
pub enum ResourceCause<'a> {
    /// Direct or nested observation.
    Refusal(&'a ResourceRefusal),
    /// Inspect the deeper branch manually.
    Truncated,
}
/// A nonallocating traversal with sixteen levels of descent.
pub struct ResourceCauses<'a> {
    stack: [Option<(&'a Error, u8)>; 16],
    next: Option<(&'a Error, u8)>,
    len: usize,
}
impl<'a> Iterator for ResourceCauses<'a> {
    type Item = ResourceCause<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (e, d) = self.next.take().or_else(|| {
                self.len = self.len.checked_sub(1)?;
                self.stack[self.len].take()
            })?;
            if d > 16 {
                return Some(ResourceCause::Truncated);
            }
            let r = match e {
                Error::CleanupFailed { operation, cleanup } => {
                    self.stack[self.len] = Some((cleanup, d + 1));
                    self.len += 1;
                    self.next = Some((operation, d + 1));
                    continue;
                }
                Error::ObjectsMayRemain(cause)
                | Error::OperationCompleted { cause, .. }
                | Error::NativeAndLocalFailure { cause, .. }
                | Error::NativeOutputAndLocalFailure { cause, .. } => {
                    self.next = Some((cause, d + 1));
                    continue;
                }
                Error::AttributeReadInterrupted { cause, .. } => cause.resource_refusal(),
                _ => e.resource_refusal(),
            };
            if let Some(r) = r {
                return Some(ResourceCause::Refusal(r));
            }
        }
    }
}
