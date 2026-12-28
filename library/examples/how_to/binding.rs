// SPDX-License-Identifier: Apache-2.0
//! Verify a private key against an independently selected public key.
use fe11::{
    BindingFailure, BindingOutcome, BindingRequest, BindingSigner, Session, SigningKey,
    SigningRequest, VerifyEngine,
};

/// Choose an authorized profile and supply a fresh unpredictable challenge.
/// Match Verified and Mismatch separately. On error, inspect sign_state()
/// before deciding whether to authorize a new attempt with a new challenge.
pub fn check_key(
    session: &Session,
    key: &SigningKey,
    profile: SigningRequest,
    trusted_spki_der: &[u8],
    fresh_challenge: [u8; 32],
    verifier: &VerifyEngine,
) -> Result<BindingOutcome, BindingFailure> {
    session.verify_key_binding(
        BindingRequest {
            signer: BindingSigner::Classical(key, profile),
            spki_der: trusted_spki_der,
            challenge: fresh_challenge,
            verifier,
            authentication: None,
        },
        None,
    )
}
