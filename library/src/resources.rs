// SPDX-License-Identifier: Apache-2.0
//! Immutable resource preferences and borrowed per-call overrides.
//!
//! Selection copies only the field a method consumes. It performs no validation,
//! allocation or native call; existing operation boundaries validate the result.

use crate::{
    AttributeTemplateLimits, InputLimits, InterfaceInventoryLimits, NativeOtpLimits, RecordLimits,
    SearchPlan,
};

/// Resource preferences selected once for a module and its sessions.
///
/// Each field has an operation that inherits it; no values are invented by the
/// library. Concrete observation plans and explicit output capacities remain
/// authoritative. These preferences are not reservations or additional quotas.
#[derive(Clone, Copy, Debug)]
pub struct ResourceDefaults {
    /// Bounds for direct native attribute templates; concrete plans keep their own bounds.
    pub templates: AttributeTemplateLimits,
    /// Complete-search result and batch bounds. Iterators read only batch_size.
    pub search: SearchPlan,
    /// Total logical value capacities in one grouped flat-attribute read.
    pub flat_batch_bytes: usize,
    /// Descriptor and value-byte bounds for native OTP parameters.
    pub otp: NativeOtpLimits,
    /// Envelope, message and fragment bounds for parsing or exporting records.
    pub records: RecordLimits,
    /// Bounds for explicit interface inventory before the module is opened.
    pub interface_inventory: InterfaceInventoryLimits,
    /// Maximum accepted native operation-state length when capture starts.
    pub state_capture_bytes: usize,
    /// Maximum retained result for begin-signature/MAC/recover operations.
    /// Calls with an explicit output_capacity do not read this preference.
    pub maximum_output: usize,
}

/// Borrowed overrides for the resources read by one operation.
///
/// Pass None to inherit the owner's preferences. Within an override, an absent
/// field also inherits. A present value preserves zero and, for SearchPlan,
/// maximum_objects: None means no result-count ceiling. Unused fields have no
/// effect; each method documents the fields and subfields it reads.
///
/// The override is never retained by an operation. Only the concrete numbers
/// already needed by its existing state are copied. Use ..Self::default() when
/// constructing a partial override; Default contains no numeric policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct ResourceOverrides {
    /// Per-call input bounds. Absent means the owner's input preference.
    /// A module still enforces its CryptoLimits ceiling.
    pub input: Option<InputLimits>,
    /// Bounds for direct native attribute templates; concrete plans keep their own bounds.
    pub templates: Option<AttributeTemplateLimits>,
    /// Complete-search result and batch bounds. Iterators read only batch_size.
    pub search: Option<SearchPlan>,
    /// Descriptor and value-byte bounds for native OTP parameters.
    pub otp: Option<NativeOtpLimits>,
    /// Envelope, message and fragment bounds for parsing or exporting records.
    pub records: Option<RecordLimits>,
    /// Bounds for explicit interface inventory before the module is opened.
    pub interface_inventory: Option<InterfaceInventoryLimits>,
    /// Total logical value capacities in one grouped flat-attribute read.
    pub flat_batch_bytes: Option<usize>,
    /// Maximum accepted native operation-state length when capture starts.
    pub state_capture_bytes: Option<usize>,
    /// Maximum retained result for begin-signature/MAC/recover operations.
    /// Calls with an explicit output_capacity do not read this preference.
    pub maximum_output: Option<usize>,
}

impl ResourceOverrides {
    pub(crate) fn input(selected: Option<&Self>, inherited: InputLimits) -> InputLimits {
        selected.and_then(|value| value.input).unwrap_or(inherited)
    }

    pub(crate) fn templates(
        selected: Option<&Self>,
        inherited: AttributeTemplateLimits,
    ) -> AttributeTemplateLimits {
        selected
            .and_then(|value| value.templates)
            .unwrap_or(inherited)
    }

    pub(crate) fn search(selected: Option<&Self>, inherited: SearchPlan) -> SearchPlan {
        selected.and_then(|value| value.search).unwrap_or(inherited)
    }

    pub(crate) fn otp(selected: Option<&Self>, inherited: NativeOtpLimits) -> NativeOtpLimits {
        selected.and_then(|value| value.otp).unwrap_or(inherited)
    }

    pub(crate) fn records(selected: Option<&Self>, inherited: RecordLimits) -> RecordLimits {
        selected
            .and_then(|value| value.records)
            .unwrap_or(inherited)
    }

    pub(crate) fn interface_inventory(
        selected: Option<&Self>,
        inherited: InterfaceInventoryLimits,
    ) -> InterfaceInventoryLimits {
        selected
            .and_then(|value| value.interface_inventory)
            .unwrap_or(inherited)
    }

    pub(crate) fn flat_batch_bytes(selected: Option<&Self>, inherited: usize) -> usize {
        selected
            .and_then(|value| value.flat_batch_bytes)
            .unwrap_or(inherited)
    }

    pub(crate) fn state_capture_bytes(selected: Option<&Self>, inherited: usize) -> usize {
        selected
            .and_then(|value| value.state_capture_bytes)
            .unwrap_or(inherited)
    }

    pub(crate) fn maximum_output(selected: Option<&Self>, inherited: usize) -> usize {
        selected
            .and_then(|value| value.maximum_output)
            .unwrap_or(inherited)
    }
}

impl crate::Module {
    /// Read immutable resource preferences without querying the native module.
    pub fn resource_defaults(&self) -> &ResourceDefaults {
        let _origin = crate::owners::enter(self.owner_origin());
        &self.inner.resources
    }

    /// Read the input preference derived from this module's crypto ceilings.
    pub fn input_defaults(&self) -> InputLimits {
        let _origin = crate::owners::enter(self.owner_origin());
        module_input(self.inner.crypto_options.limits)
    }
}

impl crate::Session {
    /// Read the resource preferences of this session's module.
    pub fn resource_defaults(&self) -> &ResourceDefaults {
        let _origin = crate::owners::enter(self.owner_origin());
        &self.inner.resources
    }

    /// Read the input preference derived from this session's module ceilings.
    pub fn input_defaults(&self) -> InputLimits {
        let _origin = crate::owners::enter(self.owner_origin());
        module_input(self.inner.crypto_options.limits)
    }
}

impl crate::AdvancedSession {
    /// Read the resource preferences of this session's module.
    pub fn resource_defaults(&self) -> &ResourceDefaults {
        self.session.resource_defaults()
    }

    /// Read the input preference derived from this session's module ceilings.
    pub fn input_defaults(&self) -> InputLimits {
        self.session.input_defaults()
    }
}

fn module_input(limits: crate::CryptoLimits) -> InputLimits {
    InputLimits {
        maximum_parts: limits.maximum_parts,
        maximum_total_bytes: limits.maximum_total_bytes,
    }
}
