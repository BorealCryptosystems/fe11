// SPDX-License-Identifier: Apache-2.0
use fe11::*;

/// Search all private RSA objects with an exact application-supplied CKA_ID.
pub fn find_private_rsa(session: &Session, id: &[u8]) -> Result<NativeObjectMatches> {
    let template = [
        AttributeInput {
            attribute: AttributeType::Standard(StandardAttribute::CLASS),
            value: AttributeInputValue::Unsigned(fe11_sys::CKO_PRIVATE_KEY as u64),
        },
        AttributeInput {
            attribute: AttributeType::Standard(StandardAttribute::KEY_TYPE),
            value: AttributeInputValue::Unsigned(fe11_sys::CKK_RSA as u64),
        },
        AttributeInput {
            attribute: AttributeType::Standard(StandardAttribute::ID),
            value: AttributeInputValue::Bytes(id),
        },
    ];
    session.find_native_objects(&template, None)
}

/// Preserve native objects and the independent descriptive result.
pub fn generate_rsa(session: &Session, mut spec: KeySpec) -> Result<CreatedObjects<KeyPair>> {
    spec.public_usages.verify = Some(true);
    spec.private_usages.sign = Some(true);
    session.generate_rsa_signing_key_pair(spec)
}

/// Sign a fresh challenge with the selected private reference and verify
/// against the application's exact DER, independently of the lookup SPKI.
pub fn verify_rsa_binding(
    session: &Session,
    pair: &DescribedClassicalKeyPair,
    trusted_spki: &[u8],
    challenge: [u8; 32],
    engine: &VerifyEngine,
) -> std::result::Result<BindingOutcome, BindingFailure> {
    let profile = SigningRequest::RsaPkcs1 {
        hash: HashAlgorithm::Sha256,
        execution: HashExecution::Pkcs11Combined,
    };
    session.verify_key_binding(
        BindingRequest {
            signer: BindingSigner::Classical(pair.private(), profile),
            spki_der: trusted_spki,
            challenge,
            verifier: engine,
            authentication: None,
        },
        None,
    )
}
