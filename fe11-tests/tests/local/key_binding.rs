// SPDX-License-Identifier: Apache-2.0
//! A search can select key A and carry SPKI B. Only an explicit signature
//! and an independent verifier can turn one such claim into an observation.
use super::resource_owners::{configuration::*, native_fixture};
use fe11::*;
use sha2::{Digest, Sha256};
use std::{num::NonZeroUsize, sync::Arc};

#[path = "key_binding/introduction.rs"]
mod introduction;
#[path = "key_binding/pqc.rs"]
mod pqc;

fn engine_digest() -> [u8; 32] {
    let hex = std::env::var("FE11_BINDING_ENGINE_SHA256").expect("engine digest");
    assert!(hex.is_ascii() && hex.len() == 64);
    let expected = std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap());
    expected
}

fn open_engine(maximum_total_bytes: usize) -> fe11::Result<VerifyEngine> {
    let expected = engine_digest();
    VerifyEngine::builder(
        std::env::var_os("FE11_BINDING_ENGINE")
            .expect("engine path")
            .into(),
        ModuleIntegrity::Sha256 {
            expected,
            on_mismatch: ModuleDigestMismatch::Refuse,
        },
        InputLimits {
            maximum_parts: Budgets::ordinary().parts,
            maximum_total_bytes,
        },
    )
    .open()
}

fn authenticated_fixture() -> fe11::Result<(Module, Session, VerifyEngine)> {
    let config = native_fixture();
    let limits = Budgets::ordinary();
    let engine = open_engine(limits.input_bytes)?;
    let mut crypto = config.options(&limits).crypto_options;
    crypto.edwards.parameter_encoding = EdwardsParameterEncoding::CurveName;
    crypto.edwards.point_encoding = EdwardsPointEncoding::DerOctetString;
    let m = config.builder(&limits).crypto_options(crypto).open()?;
    let token = select_token(&m, &config.label).expect("unique test token");
    let ctx = m.select(&token)?;
    let s = ctx.open_session(true)?;
    s.login_as(
        LoginRole::User,
        SecretPin::new(
            std::env::var("FE11_BINDING_USER_PIN")
                .expect("isolated token credential")
                .into_bytes(),
        ),
    )?;
    Ok((m, s, engine))
}

const HASH: HashAlgorithm = HashAlgorithm::Sha256;
const PSS: RsaPssParameters = RsaPssParameters {
    hash: HASH,
    mgf_hash: HASH,
    salt_length: 32,
};
const RSA: SigningRequest = SigningRequest::RsaPkcs1 {
    hash: HASH,
    execution: HashExecution::Pkcs11Combined,
};

fn admission() -> ObjectAdmission {
    ObjectAdmission {
        public_attributes: Arc::new(vec![
            Attribute::Class,
            Attribute::KeyType,
            Attribute::Id,
            Attribute::Token,
            Attribute::Private,
        ]),
        search: SearchPlan {
            maximum_objects: Some(8),
            batch_size: NonZeroUsize::new(4).unwrap(),
        },
        selection: ObjectSearchSelection { index: 0 },
        destination: DestinationPlan {
            search: DestinationSearchPlan::NotRequested,
            user: DestinationUserObservation::NotRequested,
        },
        // Bounds the small named-curve SPKI and explicitly selected metadata.
        metadata: AttributeReadPlan {
            maximum_bytes: 32768,
            clarification: AttributeClarification::BatchOnly,
        },
        observation: ObjectObservationPlan {
            private: false,
            token: false,
            verify: false,
            modifiable: false,
            copyable: false,
            destroyable: false,
            encrypt: false,
            decrypt: false,
            sign: false,
            sign_recover: false,
            verify_recover: false,
            wrap: false,
            unwrap: false,
            derive: false,
            sensitive: false,
            extractable: false,
            local: false,
            always_sensitive: false,
            never_extractable: false,
            always_authenticate: false,
            trusted: false,
            encapsulate: false,
            decapsulate: false,
            wrap_with_trusted: false,
            maximum_bytes: 32768,
        },
    }
}

fn spec(id: u8) -> ClassicalKeySpec {
    ClassicalKeySpec {
        rsa_public_exponent: Some(vec![1, 0, 1]),
        public_usages: KeyUsageRequest {
            verify: Some(true),
            ..KeyUsageRequest::omitted()
        },
        private_usages: KeyUsageRequest {
            sign: Some(true),
            ..KeyUsageRequest::omitted()
        },
        public_visibility: ObjectVisibility::Public,
        private_visibility: ObjectVisibility::Private,
        private_protection: CurrentKeyProtection {
            sensitive: true,
            extractable: false,
        },
        public_admission: admission(),
        private_admission: admission(),
        mechanisms: MechanismObservationPlan::NotRequested,
        algorithm: ClassicalKeyAlgorithm::Rsa { bits: 2048 },
        id: vec![id],
        label: format!("signer-{id}").into(),
        persistent: false,
        profiles: vec![
            SignatureProfile::RsaPkcs1(HASH),
            SignatureProfile::RsaPss(PSS),
        ],
    }
}

fn challenge(s: &Session) -> fe11::Result<[u8; 32]> {
    Ok(s.generate_random(32)?
        .as_slice()
        .try_into()
        .expect("challenge width"))
}

fn count(module: &Module) -> fe11::Result<(u64, u64)> {
    let calls = module.call_counts()?;
    Ok((
        *calls.get("C_SignInit").unwrap_or(&0),
        *calls.get("C_Sign").unwrap_or(&0),
    ))
}

fn request<'a>(
    signer: BindingSigner<'a>,
    spki_der: &'a [u8],
    challenge: [u8; 32],
    verifier: &'a VerifyEngine,
) -> BindingRequest<'a> {
    BindingRequest {
        signer,
        spki_der,
        challenge,
        verifier,
        authentication: None,
    }
}

fn positive(
    s: &Session,
    m: &Module,
    input: BindingRequest<'_>,
    expected_mechanism: u64,
    resources: Option<&ResourceOverrides>,
) -> VerifiedKeyBinding {
    let contextual = input.authentication.is_some();
    let digest: [u8; 32] = Sha256::digest(input.spki_der).into();
    let transcript: [u8; 32] = Sha256::new()
        .chain_update(b"Fe11-KeyBinding-v1")
        .chain_update(input.challenge)
        .chain_update(digest)
        .finalize()
        .into();
    let before = count(m).unwrap();
    let BindingOutcome::Verified(receipt) = s.verify_key_binding(input, resources).unwrap() else {
        panic!("signature did not verify")
    };
    assert_eq!(count(m).unwrap(), (before.0 + 1, before.1 + 1));
    assert_eq!(receipt.spki_sha256(), digest);
    assert_eq!(receipt.transcript_sha256(), transcript);
    assert_eq!(receipt.profile().requested_mechanism(), expected_mechanism);
    assert_eq!(receipt.profile().selected_mechanism(), expected_mechanism);
    assert_eq!(receipt.profile().context_login(), contextual);
    receipt
}

#[test]
#[ignore = "requires an isolated test token, USER login and a pinned verification engine"]
fn binding_and_declaration() -> fe11::Result<()> {
    let (m, s, engine) = authenticated_fixture()?;
    let none = MechanismObservationPlan::NotRequested;
    let a = s.generate_classical_key_pair(spec(1), none)?.observation?;
    let b = s.generate_classical_key_pair(spec(2), none)?.observation?;
    assert_eq!(a.evidence().origin(), KeyOrigin::GeneratedTogether);
    assert_eq!(
        a.private().spki_fingerprint().provenance(),
        PublicMaterialOrigin::ObservedPublic
    );
    assert_eq!(
        a.public().evidence().binding(),
        BindingStatus::NotApplicable
    );
    let before = count(&m)?;
    let lookup = || {
        s.find_classical_key_pair(
            &[1],
            b.public_der(),
            &spec(1).profiles,
            none,
            none,
            admission(),
            admission(),
        )
    };
    let selected = lookup()?;
    let again = lookup()?;
    assert_eq!(count(&m)?, before);
    assert_eq!(selected.public_der(), b.public_der());
    let facts = selected.evidence();
    assert_eq!(facts.origin(), KeyOrigin::Selected);
    assert_eq!(facts.comparison(), KeyComparison::NotCompared);
    assert_eq!(facts.public_material(), PublicMaterialOrigin::Declared);
    assert_eq!(facts.private().class(), KeyObservation::Observed);
    assert_eq!(facts.public().public_value(), KeyObservation::Unobserved);
    let k = selected.private();
    assert_eq!(
        k.spki_fingerprint().provenance(),
        PublicMaterialOrigin::Declared
    );
    assert_eq!(
        k.spki_fingerprint().sha256(),
        b.private().spki_fingerprint().sha256()
    );
    let sign = || BindingSigner::Classical(k, RSA);
    // Engine defaults apply only in the absence of an explicit preference.
    let small = open_engine(81)?;
    let before = count(&m)?;
    let small_request = |challenge| request(sign(), a.public_der(), challenge, &small);
    let refused = s
        .verify_key_binding(small_request(challenge(&s)?), None)
        .err()
        .expect("engine default");
    assert_eq!(refused.sign_state(), BindingSignState::NotStarted);
    let override_for_key = ResourceOverrides {
        input: Some(InputLimits {
            maximum_parts: 1,
            maximum_total_bytes: a.public_der().len(),
        }),
        ..ResourceOverrides::default()
    };
    let over_ceiling = ResourceOverrides {
        input: Some(InputLimits {
            maximum_parts: 1,
            maximum_total_bytes: Budgets::ordinary().input_bytes + 1,
        }),
        ..ResourceOverrides::default()
    };
    let refused = s
        .verify_key_binding(small_request(challenge(&s)?), Some(&over_ceiling))
        .err()
        .expect("module ceiling");
    assert_eq!(refused.sign_state(), BindingSignState::NotStarted);
    assert_eq!(count(&m)?, before);
    positive(
        &s,
        &m,
        small_request(challenge(&s)?),
        fe11_sys::CKM_SHA256_RSA_PKCS as u64,
        Some(&override_for_key),
    );
    let proof = positive(
        &s,
        &m,
        request(sign(), a.public_der(), challenge(&s)?, &engine),
        fe11_sys::CKM_SHA256_RSA_PKCS as u64,
        None,
    );
    assert_eq!(proof.verifier().source_sha256(), engine_digest());
    assert_eq!(proof.private_reference().origin(), KeyOrigin::Selected);
    assert_eq!(
        proof.reference_relation(BindingKeyRef::Classical(k)),
        ReferenceRelation::SameHistorical
    );
    for other in [a.private(), again.private(), b.private()] {
        assert_eq!(
            proof.reference_relation(BindingKeyRef::Classical(other)),
            ReferenceRelation::Different
        );
    }
    assert_eq!(k.evidence().binding(), BindingStatus::NotPerformed);
    let before = count(&m)?;
    assert!(matches!(
        s.verify_key_binding(
            request(sign(), b.public_der(), challenge(&s)?, &engine),
            None
        ),
        Ok(BindingOutcome::Mismatch)
    ));
    assert_eq!(count(&m)?, (before.0 + 1, before.1 + 1));
    let before = count(&m)?;
    let mut suffix = a.public_der().to_vec();
    suffix.push(0);
    for invalid in [
        &suffix[..],
        &a.public_der()[..a.public_der().len() - 1],
        &[],
    ] {
        let failure = s
            .verify_key_binding(request(sign(), invalid, challenge(&s)?, &engine), None)
            .err()
            .expect("invalid DER");
        assert_eq!(failure.stage(), BindingStage::Preparation);
        assert_eq!(failure.sign_state(), BindingSignState::NotStarted);
    }
    assert_eq!(count(&m)?, before);
    let bounded = ResourceOverrides {
        input: Some(InputLimits {
            maximum_parts: 1,
            maximum_total_bytes: 81,
        }),
        ..ResourceOverrides::default()
    };
    let failure = s
        .verify_key_binding(
            request(sign(), a.public_der(), challenge(&s)?, &engine),
            Some(&bounded),
        )
        .err()
        .expect("insufficient input bound");
    assert_eq!(failure.sign_state(), BindingSignState::NotStarted);
    assert_eq!(count(&m)?, before);
    let pss = SigningRequest::RsaPss {
        parameters: PSS,
        execution: HashExecution::RustSoftware,
    };
    let second = positive(
        &s,
        &m,
        request(
            BindingSigner::Classical(k, pss),
            a.public_der(),
            challenge(&s)?,
            &engine,
        ),
        fe11_sys::CKM_RSA_PKCS_PSS as u64,
        None,
    );
    assert_ne!(proof.transcript_sha256(), second.transcript_sha256());
    assert_eq!(second.profile().algorithm(), BindingAlgorithm::RsaPss(PSS));
    assert!(proof.private_reference() == second.private_reference());
    other_profiles(&m, &s, &engine, a.public_der())?;
    s.logout()?;
    assert_eq!(
        proof.reference_relation(BindingKeyRef::Classical(k)),
        ReferenceRelation::SameRetired
    );
    let before = count(&m)?;
    let failure = s
        .verify_key_binding(
            request(sign(), a.public_der(), challenge(&s)?, &engine),
            None,
        )
        .err()
        .expect("logged-out private key");
    // A historical receipt grants no authority. The module still
    // adjudicates the new Init and Fe11 preserves the native refusal.
    assert_eq!(failure.sign_state(), BindingSignState::Attempted);
    assert_eq!(failure.stage(), BindingStage::Signing);
    assert!(
        matches!(failure.cause(),Error::Native{function:"C_SignInit",code,..}
        if *code == fe11_sys::CKR_OBJECT_HANDLE_INVALID as u64),
        "{failure:?}"
    );
    assert_eq!(count(&m)?, (before.0 + 1, before.1));
    drop((selected, again, a, b));
    s.close()?;
    m.close()
}

fn other_profiles(m: &Module, s: &Session, engine: &VerifyEngine, der: &[u8]) -> fe11::Result<()> {
    let none = MechanismObservationPlan::NotRequested;
    let selector = || ObjectSelector {
        companion_selection: ObjectSearchSelection { index: 0 },
        admission: admission(),
        class: ObjectClass::PrivateKey,
        id: vec![1],
    };
    let key = s.find_exact(selector())?;
    let parameters = PssParams {
        hash: fe11_sys::CKM_SHA256 as u64,
        mgf: fe11_sys::CKG_MGF1_SHA256 as u64,
        salt_length: 32,
    };
    let proof = positive(
        s,
        m,
        request(
            BindingSigner::Pss(&key, parameters),
            der,
            challenge(s)?,
            engine,
        ),
        fe11_sys::CKM_RSA_PKCS_PSS as u64,
        None,
    );
    assert_eq!(proof.profile().route(), BindingRoute::Digest32);
    let oaep = s.find_oaep_exact(selector())?;
    assert_eq!(oaep.evidence().binding(), BindingStatus::NotApplicable);
    let before = count(m)?;
    let failure = s
        .verify_key_binding(
            request(
                BindingSigner::Pss(&oaep, parameters),
                der,
                challenge(s)?,
                engine,
            ),
            None,
        )
        .err()
        .expect("OAEP route");
    assert!(matches!(
        failure.cause(),
        Error::Rejected(
            RejectionReason::ObjectReferences(ObjectReferencesRejection::BindingRouteInapplicable),
            _
        )
    ));
    assert_eq!(failure.sign_state(), BindingSignState::NotStarted);
    assert_eq!(count(m)?, before);
    let transport = s
        .generate_transport_signing_key_pair(
            SigningIntroductionSpec {
                key: spec(3),
                history_observation: HistoryObservationPlan {
                    sensitive: true,
                    extractable: true,
                    always_sensitive: true,
                    never_extractable: true,
                    local: true,
                    generation: true,
                    maximum_bytes: 32,
                },
            },
            none,
        )?
        .observation?;
    let proof = positive(
        s,
        m,
        request(
            BindingSigner::Introduced(transport.private(), RSA),
            transport.public_der(),
            challenge(s)?,
            engine,
        ),
        fe11_sys::CKM_SHA256_RSA_PKCS as u64,
        None,
    );
    assert_eq!(proof.profile().route(), BindingRoute::Introduced);
    assert_eq!(
        proof.private_reference().origin(),
        KeyOrigin::GeneratedTogether
    );
    let mut ec = spec(4);
    ec.algorithm = ClassicalKeyAlgorithm::Ecdsa(EcCurve::P256);
    ec.rsa_public_exponent = None;
    ec.profiles = vec![SignatureProfile::Ecdsa(HASH)];
    let pair = s.generate_classical_key_pair(ec, none)?.observation?;
    let ecdsa = SigningRequest::Ecdsa {
        hash: HASH,
        execution: HashExecution::RustSoftware,
    };
    positive(
        s,
        m,
        request(
            BindingSigner::Classical(pair.private(), ecdsa),
            pair.public_der(),
            challenge(s)?,
            engine,
        ),
        fe11_sys::CKM_ECDSA as u64,
        None,
    );
    let mut ed = spec(5);
    ed.algorithm = ClassicalKeyAlgorithm::Ed25519;
    ed.rsa_public_exponent = None;
    ed.profiles = vec![SignatureProfile::Ed25519];
    let pair = s.generate_classical_key_pair(ed, none)?.observation?;
    // The public key fits in both bounds. Only the transcript requires 82 bytes.
    assert_eq!(pair.public_der().len(), 44);
    let limit = |maximum_total_bytes| ResourceOverrides {
        input: Some(InputLimits {
            maximum_parts: 1,
            maximum_total_bytes,
        }),
        ..ResourceOverrides::default()
    };
    let before = count(m)?;
    let failure = s
        .verify_key_binding(
            request(
                BindingSigner::Classical(pair.private(), SigningRequest::Ed25519),
                pair.public_der(),
                challenge(s)?,
                engine,
            ),
            Some(&limit(81)),
        )
        .err()
        .expect("transcript over bound");
    assert_eq!(failure.sign_state(), BindingSignState::NotStarted);
    assert_eq!(count(m)?, before);
    let receipt = positive(
        s,
        m,
        request(
            BindingSigner::Classical(pair.private(), SigningRequest::Ed25519),
            pair.public_der(),
            challenge(s)?,
            engine,
        ),
        fe11_sys::CKM_EDDSA as u64,
        Some(&limit(82)),
    );
    assert_eq!(
        receipt.profile().algorithm(),
        BindingAlgorithm::EdDsa(EdDsaVariant::Ed25519)
    );
    Ok(())
}
