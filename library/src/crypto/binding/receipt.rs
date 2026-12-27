// SPDX-License-Identifier: Apache-2.0
//! Local, historical evidence. Nothing in a receipt grants access to a key.
use super::*;
use std::sync::{atomic::Ordering, Arc};

/// One admitted reference, independent of any reused native object number.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BindingReference {
    birth: OwnerId,
    runtime: OwnerId,
    context: OwnerId,
    generation: u64,
    origin: KeyOrigin,
    authentication: Option<u64>,
}
impl BindingReference {
    /// Opaque birth of the admitted view. Aliases may share a quota owner
    /// while representing different admissions.
    pub fn birth(&self) -> OwnerId {
        self.birth
    }
    /// Runtime incarnation, not a module address.
    pub fn runtime(&self) -> OwnerId {
        self.runtime
    }
    /// Opaque context incarnation.
    pub fn context(&self) -> OwnerId {
        self.context
    }
    /// Token context generation observed by the signer.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Admission route of this view.
    pub fn origin(&self) -> KeyOrigin {
        self.origin
    }
}

/// The comparison never authorizes another use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceRelation {
    /// A distinct local incarnation, even if the public bytes match.
    Different,
    /// The same historical reference, with no retirement observed.
    SameHistorical,
    /// The reference matched, but a retirement or invalidation was observed.
    SameRetired,
    /// Insufficient local evidence, including a busy or unavailable ledger.
    Unobservable,
}

/// Borrow the exact private view to compare with a past observation.
#[derive(Clone, Copy)]
pub enum BindingKeyRef<'a> {
    /// Classical signing reference.
    Classical(&'a SigningKey),
    /// Export-capable or introduced signing reference.
    Introduced(&'a IntroducedSigningKey),
    /// Private object on the SHA-256 PSS route.
    Pss(&'a ObjectRef),
    /// Post-quantum signing reference.
    Pqc(&'a PqcSigningKey),
}

struct Identity<'a> {
    birth: Option<OwnerId>,
    inner: &'a Arc<crate::module::Inner>,
    native: &'a crate::managed::NativeIdentity,
    access: crate::managed::ObjectAccess,
    creator: &'a crate::managed::ObjectCreator,
    evidence: KeyEvidence,
}
impl<'a> BindingKeyRef<'a> {
    fn identity(self) -> Identity<'a> {
        let (key, evidence) = match self {
            Self::Classical(k) => (k.management_reference(), k.evidence()),
            Self::Introduced(k) => (k.managed(), k.evidence()),
            Self::Pqc(k) => (k.management_reference(), k.evidence()),
            Self::Pss(k) => {
                return Identity {
                    birth: k.identity.birth,
                    inner: &k.inner,
                    native: &k.identity.native,
                    access: k.identity.access,
                    creator: &k.identity.creator,
                    evidence: k.evidence(),
                }
            }
        };
        Identity {
            birth: key.admission_birth,
            inner: &key.inner,
            native: &key.identity.native,
            access: key.identity.access,
            creator: &key.identity.creator,
            evidence,
        }
    }
    pub(super) fn prepare(self, session: &Session) -> Result<BindingReference> {
        let id = self.identity();
        use crate::ObjectReferencesRejection as Reason;
        let reject = |reason| Error::rejected(crate::RejectionReason::ObjectReferences(reason));
        if id.evidence.binding() != BindingStatus::NotPerformed {
            return Err(reject(Reason::BindingRouteInapplicable));
        }
        if !Arc::ptr_eq(&session.inner, id.inner)
            || id.native.session != session.uid
            || id.native.generation != session.snapshot.generation
            || id.native.revoked.load(Ordering::Acquire)
        {
            return Err(reject(Reason::ReferencePreparationInvalidated));
        }
        let unavailable = || reject(Reason::BindingIdentityUnavailable);
        // Only copy immutable identifiers. The signing driver checks this
        // same borrowed view under its own permit before native use.
        Ok(BindingReference {
            birth: id.birth.ok_or_else(unavailable)?,
            runtime: session.inner.owner_runtime.ok_or_else(unavailable)?,
            context: session.snapshot.owner_context.ok_or_else(unavailable)?,
            generation: id.native.generation,
            origin: id.evidence.origin(),
            authentication: id
                .access
                .authentication()
                .map(|_| session.snapshot.authentication_stamp()),
        })
    }
}

/// Selected verification image and its integrity observations. No file path.
pub struct BindingVerifier {
    source: [u8; 32],
    abi: u32,
    version: [u32; 3],
    openssl: u64,
    integrity: crate::ModuleIntegrityReport,
    matches: crate::Observation<bool>,
    pinned: crate::Observation<bool>,
}
impl BindingVerifier {
    pub(super) fn from_engine(engine: &VerifyEngine) -> Self {
        let i = engine.info();
        Self {
            source: i.source_sha256,
            abi: i.abi_version,
            version: i.implementation_version,
            openssl: i.openssl_version,
            integrity: i.integrity.clone(),
            matches: i.image_matches_source.clone(),
            pinned: i.windows_file_pinned.clone(),
        }
    }
    /// SHA-256 of the caller-selected engine source.
    pub fn source_sha256(&self) -> [u8; 32] {
        self.source
    }
    /// Verification protocol ABI.
    pub fn abi_version(&self) -> u32 {
        self.abi
    }
    /// Engine's declared implementation version.
    pub fn implementation_version(&self) -> [u32; 3] {
        self.version
    }
    /// OpenSSL version reported by the selected engine.
    pub fn openssl_version(&self) -> u64 {
        self.openssl
    }
    /// Integrity selection and outcome for this image.
    pub fn integrity(&self) -> &crate::ModuleIntegrityReport {
        &self.integrity
    }
    /// Whether the loaded image was observed to match its source.
    pub fn image_matches_source(&self) -> &crate::Observation<bool> {
        &self.matches
    }
    /// Whether the source was pinned by the Windows loader.
    pub fn windows_file_pinned(&self) -> &crate::Observation<bool> {
        &self.pinned
    }
}

/// A positive verification by the selected engine. Only the domain,
/// challenge and SPKI digest entered the signed message. The remaining
/// fields describe local observations, not a portable attestation.
pub struct VerifiedKeyBinding {
    pub(super) reference: BindingReference,
    pub(super) spki: [u8; 32],
    pub(super) transcript: [u8; 32],
    pub(super) profile: BindingProfile,
    pub(super) verifier: BindingVerifier,
}
impl VerifiedKeyBinding {
    /// Private reference used for this signature.
    pub fn private_reference(&self) -> BindingReference {
        self.reference
    }
    /// SHA-256 of the exact SPKI passed to the verifier.
    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }
    /// SHA-256 of the 82-byte transcript before any signature prehash.
    pub fn transcript_sha256(&self) -> [u8; 32] {
        self.transcript
    }
    /// Signature parameters and execution route.
    pub fn profile(&self) -> &BindingProfile {
        &self.profile
    }
    /// Verification engine observed by this operation.
    pub fn verifier(&self) -> &BindingVerifier {
        &self.verifier
    }
    /// Compare a live Rust view without blocking, native calls or login.
    /// A match cannot establish current token state or physical continuity.
    pub fn reference_relation(&self, key: BindingKeyRef<'_>) -> ReferenceRelation {
        use ReferenceRelation::*;
        let id = key.identity();
        let Some(birth) = id.birth else {
            return Unobservable;
        };
        let r = &self.reference;
        if birth != r.birth {
            return Different;
        }
        if id.inner.owner_runtime != Some(r.runtime)
            || id.native.generation != r.generation
            || id.native.revoked.load(Ordering::Acquire)
        {
            return SameRetired;
        }
        id.inner.session_ledger.binding_relation(
            id.native.session,
            r.context,
            r.authentication,
            id.creator,
        )
    }
}
