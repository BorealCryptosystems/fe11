// SPDX-License-Identifier: Apache-2.0
//! Facts established while admitting a key. Observing a public companion
//! and verifying a signature with a supplied SPKI are separate operations.

/// How this view was obtained, independently of the token's CKA_LOCAL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyOrigin {
    /// Selected existing objects.
    Selected,
    /// Returned by one generation call. This does not bind later combinations.
    GeneratedTogether,
    /// From a key import.
    Imported,
    /// From an unwrap operation.
    Unwrapped,
    /// Reserved for a future derived view. No current admission emits this origin.
    DerivedView,
    /// No origin established.
    Unknown,
}

/// Source of the public material associated with this view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicMaterialOrigin {
    /// Supplied by the caller, even if structurally validated.
    Declared,
    /// Read from the public object.
    ObservedPublic,
    /// Reconstructed from public components on the private object.
    ObservedPrivateComponents,
    /// No public material associated with this view.
    Absent,
}

/// Comparison against a supplied description. Never a proof of possession.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyComparison {
    /// No comparison of key material or algorithm parameters.
    NotCompared,
    /// Checked parameters such as a curve or parameter set only.
    ParametersOnly,
    /// Reserved for an exact public-byte comparison. Current admissions do not emit it.
    PublicBytesMatched,
}

/// Applicability of the explicit signing service. No implicit proof is run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingStatus {
    /// A signing view is present. The selected profile can still be refused.
    NotPerformed,
    /// This view has no applicable signing route.
    NotApplicable,
}

/// Whether a native value was read and decoded successfully.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyObservation {
    /// The admission path observed the value.
    Observed,
    /// No such observation is asserted.
    Unobserved,
}

/// Independent observations on one side of a pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyObservations {
    class: KeyObservation,
    key_type: KeyObservation,
    parameters: KeyObservation,
    value: KeyObservation,
}
impl KeyObservations {
    const NONE: Self = Self {
        class: KeyObservation::Unobserved,
        key_type: KeyObservation::Unobserved,
        parameters: KeyObservation::Unobserved,
        value: KeyObservation::Unobserved,
    };
    // Only used at publication after the required class and key type checks.
    fn identity(parameters: bool, value: bool) -> Self {
        use KeyObservation::*;
        Self {
            class: Observed,
            key_type: Observed,
            parameters: if parameters { Observed } else { Unobserved },
            value: if value { Observed } else { Unobserved },
        }
    }
    /// CKA_CLASS.
    pub fn class(self) -> KeyObservation {
        self.class
    }
    /// CKA_KEY_TYPE.
    pub fn key_type(self) -> KeyObservation {
        self.key_type
    }
    /// Domain or parameter set read from this object.
    pub fn parameters(self) -> KeyObservation {
        self.parameters
    }
    /// Public value or components read from this object, never secret bytes.
    pub fn public_value(self) -> KeyObservation {
        self.value
    }
}

/// Admission facts. Individual views expose observations only for their own
/// side, even if the associated SPKI came from a companion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyEvidence {
    origin: KeyOrigin,
    material: PublicMaterialOrigin,
    comparison: KeyComparison,
    binding: BindingStatus,
    public: KeyObservations,
    private: KeyObservations,
}
impl KeyEvidence {
    /// Admission route, independent of the object's historical attributes.
    pub fn origin(self) -> KeyOrigin {
        self.origin
    }
    /// Provenance of the associated public bytes.
    pub fn public_material(self) -> PublicMaterialOrigin {
        self.material
    }
    /// Scope of actual comparison against the supplied description.
    pub fn comparison(self) -> KeyComparison {
        self.comparison
    }
    /// Whether a separate binding check is applicable.
    pub fn binding(self) -> BindingStatus {
        self.binding
    }
    /// Facts about the public side.
    pub fn public(self) -> KeyObservations {
        self.public
    }
    /// Facts about the private side.
    pub fn private(self) -> KeyObservations {
        self.private
    }

    fn new(origin: KeyOrigin, material: PublicMaterialOrigin) -> Self {
        Self {
            origin,
            material,
            comparison: KeyComparison::NotCompared,
            binding: BindingStatus::NotApplicable,
            public: KeyObservations::NONE,
            private: KeyObservations::NONE,
        }
    }
    pub(crate) fn native() -> Self {
        Self::new(KeyOrigin::GeneratedTogether, PublicMaterialOrigin::Absent)
    }
    pub(crate) fn admission(
        origin: KeyOrigin,
        material: PublicMaterialOrigin,
        parameters: bool,
        private: bool,
        signing: bool,
    ) -> Self {
        let mut result = Self::new(origin, material);
        if parameters {
            result.comparison = KeyComparison::ParametersOnly;
        }
        if signing {
            result.binding = BindingStatus::NotPerformed;
        }
        if private {
            result.private = KeyObservations::identity(
                parameters,
                material == PublicMaterialOrigin::ObservedPrivateComponents,
            );
        } else {
            result.public = KeyObservations::identity(
                parameters,
                material == PublicMaterialOrigin::ObservedPublic,
            );
        }
        result
    }
    pub(crate) fn pair(mut self, public: Self) -> Self {
        self.public = public.public;
        self
    }
    pub(crate) fn generated_pair(mut self) -> Self {
        self.public =
            KeyObservations::identity(self.private.parameters == KeyObservation::Observed, true);
        self
    }
    pub(crate) fn classical(generated: bool, parameters: bool, private: bool) -> Self {
        let (origin, material) = if generated {
            (
                KeyOrigin::GeneratedTogether,
                PublicMaterialOrigin::ObservedPublic,
            )
        } else {
            (KeyOrigin::Selected, PublicMaterialOrigin::Declared)
        };
        Self::admission(origin, material, parameters, private, private)
    }
    pub(crate) fn asymmetric(generated: bool, private: bool, signing: bool) -> Self {
        let origin = if generated {
            KeyOrigin::GeneratedTogether
        } else {
            KeyOrigin::Selected
        };
        Self::admission(
            origin,
            PublicMaterialOrigin::ObservedPublic,
            true,
            private,
            signing,
        )
    }
    pub(crate) fn imported(parameters: bool, private: bool, signing: bool) -> Self {
        Self::admission(
            KeyOrigin::Imported,
            PublicMaterialOrigin::Declared,
            parameters,
            private,
            signing,
        )
    }
    pub(crate) fn introduced(origin: crate::IntroductionOrigin, signing: bool) -> Self {
        use crate::IntroductionOrigin::*;
        let route = match origin {
            Generated => KeyOrigin::GeneratedTogether,
            Imported => KeyOrigin::Imported,
            Unwrapped => KeyOrigin::Unwrapped,
            ObservedLocal | ObservedNonLocal | ObservedUnknown => KeyOrigin::Selected,
        };
        let material = match route {
            KeyOrigin::GeneratedTogether => PublicMaterialOrigin::ObservedPublic,
            KeyOrigin::Selected | KeyOrigin::Unwrapped if !signing => PublicMaterialOrigin::Absent,
            _ => PublicMaterialOrigin::Declared,
        };
        let domain =
            !signing && matches!(route, KeyOrigin::GeneratedTogether | KeyOrigin::Selected);
        Self::admission(route, material, domain, true, signing)
    }
}

/// SHA-256 over the exact SPKI associated with the admitted key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SpkiFingerprint {
    sha256: [u8; 32],
    provenance: PublicMaterialOrigin,
}
impl SpkiFingerprint {
    pub(crate) fn new(sha256: [u8; 32], provenance: PublicMaterialOrigin) -> Self {
        Self { sha256, provenance }
    }
    /// Digest bytes, regardless of material provenance.
    pub fn sha256(self) -> [u8; 32] {
        self.sha256
    }
    /// Whether this digest describes supplied or observed public material.
    pub fn provenance(self) -> PublicMaterialOrigin {
        self.provenance
    }
}
