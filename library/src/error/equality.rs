// SPDX-License-Identifier: Apache-2.0
//! An observation does not change the identity of an error.
use super::{AttributeAdmissionFailure, Error};
impl Eq for AttributeAdmissionFailure {}
impl PartialEq for AttributeAdmissionFailure {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Busy(a, _), Self::Busy(b, _)) => a == b,
            (
                Self::ResourceLimitExceeded {
                    resource: aresource,
                    requested: arequested,
                    limit: alimit,
                    ..
                },
                Self::ResourceLimitExceeded {
                    resource: bresource,
                    requested: brequested,
                    limit: blimit,
                    ..
                },
            ) => aresource == bresource && arequested == brequested && alimit == blimit,
            (Self::Cancelled(_), Self::Cancelled(_)) => true,
            (Self::Deadline(_), Self::Deadline(_)) => true,
            _ => false,
        }
    }
}
impl Eq for Error {}
impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Unsupported(a), Self::Unsupported(b)) => a == b,
            (
                Self::InitParameterChangeBeforeEffect { field: afield },
                Self::InitParameterChangeBeforeEffect { field: bfield },
            ) => afield == bfield,
            (Self::Rejected(a, _), Self::Rejected(b, _)) => a == b,
            (
                Self::LoaderObservationUnavailable {
                    channel: achannel,
                    cause: acause,
                },
                Self::LoaderObservationUnavailable {
                    channel: bchannel,
                    cause: bcause,
                },
            ) => achannel == bchannel && acause == bcause,
            (
                Self::ContentUnavailable { status: astatus },
                Self::ContentUnavailable { status: bstatus },
            ) => astatus == bstatus,
            (
                Self::Native {
                    function: afunction,
                    code: acode,
                    may_have_effect: amay_have_effect,
                },
                Self::Native {
                    function: bfunction,
                    code: bcode,
                    may_have_effect: bmay_have_effect,
                },
            ) => afunction == bfunction && acode == bcode && amay_have_effect == bmay_have_effect,
            (Self::CipherBufferRequired(a), Self::CipherBufferRequired(b)) => a == b,
            (Self::SignatureBufferRequired(a), Self::SignatureBufferRequired(b)) => a == b,
            (
                Self::OperationCompleted {
                    function: afunction,
                    cause: acause,
                },
                Self::OperationCompleted {
                    function: bfunction,
                    cause: bcause,
                },
            ) => afunction == bfunction && acause == bcause,
            (
                Self::NativeAndLocalFailure {
                    function: afunction,
                    code: acode,
                    cause: acause,
                },
                Self::NativeAndLocalFailure {
                    function: bfunction,
                    code: bcode,
                    cause: bcause,
                },
            ) => afunction == bfunction && acode == bcode && acause == bcause,
            (
                Self::NativeOutputAndLocalFailure {
                    size: asize,
                    cause: acause,
                },
                Self::NativeOutputAndLocalFailure {
                    size: bsize,
                    cause: bcause,
                },
            ) => asize == bsize && acause == bcause,
            (
                Self::OutputSizeRejected {
                    size: asize,
                    reason: areason,
                },
                Self::OutputSizeRejected {
                    size: bsize,
                    reason: breason,
                },
            ) => asize == bsize && areason == breason,
            (
                Self::OutputBufferTooSmall {
                    function: afunction,
                    code: acode,
                    required: arequired,
                    capacity: acapacity,
                },
                Self::OutputBufferTooSmall {
                    function: bfunction,
                    code: bcode,
                    required: brequired,
                    capacity: bcapacity,
                },
            ) => {
                afunction == bfunction
                    && acode == bcode
                    && arequired == brequired
                    && acapacity == bcapacity
            }
            (Self::ObjectsMayRemain(a), Self::ObjectsMayRemain(b)) => a == b,
            (
                Self::CleanupFailed {
                    operation: aoperation,
                    cleanup: acleanup,
                },
                Self::CleanupFailed {
                    operation: boperation,
                    cleanup: bcleanup,
                },
            ) => aoperation == boperation && acleanup == bcleanup,
            (Self::InvalidCiphertext, Self::InvalidCiphertext) => true,
            (Self::Busy(a, _), Self::Busy(b, _)) => a == b,
            (
                Self::ResourceLimitExceeded {
                    resource: aresource,
                    requested: arequested,
                    limit: alimit,
                    ..
                },
                Self::ResourceLimitExceeded {
                    resource: bresource,
                    requested: brequested,
                    limit: blimit,
                    ..
                },
            ) => aresource == bresource && arequested == brequested && alimit == blimit,
            (
                Self::AttributeReadInterrupted {
                    calls: acalls,
                    cause: acause,
                },
                Self::AttributeReadInterrupted {
                    calls: bcalls,
                    cause: bcause,
                },
            ) => acalls == bcalls && acause == bcause,
            (
                Self::AttributeReadInvalid {
                    call: acall,
                    reason: areason,
                },
                Self::AttributeReadInvalid {
                    call: bcall,
                    reason: breason,
                },
            ) => acall == bcall && areason == breason,
            (Self::AdmissionCancelled(_), Self::AdmissionCancelled(_)) => true,
            (Self::AdmissionDeadline(_), Self::AdmissionDeadline(_)) => true,
            (Self::Poisoned, Self::Poisoned) => true,
            _ => false,
        }
    }
}
