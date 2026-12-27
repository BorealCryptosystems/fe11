// SPDX-License-Identifier: Apache-2.0
//! Post-quantum signatures and canonical public encodings.

mod admission;
mod catalogue;
mod encoding;
mod frame;
mod hash;
mod imported;
mod keys;
mod multipart;
mod operations;
mod owned;
mod parameters;
mod public_import;
mod public_verifier;
mod verify_signature;

pub(crate) use owned::{
    PqcBoundOwnerStorage, PqcOwnerPlan, PqcOwnerStorage, PqcPairInitial, PqcPairPlan,
    PqcPairStorage, PreparedPqcPair,
};

pub use catalogue::{MlDsaParameterSet, PqcAlgorithm, SlhDsaParameterSet};
pub use encoding::{PqcPublicKey, PqcSignature};
pub use keys::{PqcKeyPair, PqcKeySpec, PqcSigningKey, PqcVerificationKey};

pub use hash::PqcHash;
pub use parameters::{PqcHedging, PqcSignatureMode, PqcSignatureParameters};

/// Probe the exact verifier before signing. Only Prehashed signs a digest;
/// HashMessage retains the original input for the combined token mechanism.
pub(super) fn prepare_binding(
    engine: &crate::VerifyEngine,
    public: &PqcPublicKey,
    params: &PqcSignatureParameters,
    message: &[u8],
) -> crate::Result<(Option<crate::SecretBytes>, u64)> {
    let mechanism = params.mechanism_type(public.algorithm())?;
    let context =
        super::public_verifier::Context::selected(Some(engine)).map_err(crate::Error::rejected)?;
    let key = public_verifier::PublicKey::new(&context, public).map_err(crate::Error::rejected)?;
    key.prepare(params).map_err(crate::Error::rejected)?;
    let digest = match params.mode() {
        PqcSignatureMode::Prehashed(hash) => Some(
            public_verifier::prehash(&context, hash, message).map_err(crate::Error::rejected)?,
        ),
        _ => None,
    };
    Ok((digest, mechanism as u64))
}
