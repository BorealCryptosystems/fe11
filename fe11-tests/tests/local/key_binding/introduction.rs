// SPDX-License-Identifier: Apache-2.0
//! RFC 8032 section 7.1, test 1. Both halves of this example are public.
use super::*;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn introduction(id: u8) -> SigningIntroductionSpec {
    let mut key = spec(id);
    key.algorithm = ClassicalKeyAlgorithm::Ed25519;
    key.rsa_public_exponent = None;
    key.profiles = vec![SignatureProfile::Ed25519];
    SigningIntroductionSpec {
        key,
        history_observation: HistoryObservationPlan {
            sensitive: true,
            extractable: true,
            always_sensitive: true,
            never_extractable: true,
            local: true,
            generation: true,
            maximum_bytes: 32,
        },
    }
}

#[test]
#[ignore = "uses a wrong PIN once; only on a freshly provisioned disposable token"]
fn contextual_signing() -> fe11::Result<()> {
    assert_eq!(std::env::var("FE11_DISPOSABLE_TOKEN").as_deref(), Ok("yes"));
    let (m, s, engine) = authenticated_fixture()?;
    let seed = bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = bytes(
        "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    let header = bytes("302e020100300506032b657004220420");
    let mut private = SecretBytes::new(header.len() + seed.len())?;
    let (prefix, rest) = private.as_mut_slice().split_at_mut(header.len());
    prefix.copy_from_slice(&header);
    rest.copy_from_slice(&seed);
    let before = count(&m)?;
    let imported = s
        .import_signing_key(introduction(6), private, &public)?
        .observation?;
    assert_eq!(
        imported.evidence().private().parameters(),
        KeyObservation::Unobserved
    );
    assert_eq!(count(&m)?, before);

    // Require context authentication on a separate, session-only private key.
    use AttributeInputValue::{Boolean, Bytes, Unsigned};
    use StandardAttribute as A;
    let spec = introduction(7);
    let attr = |kind: A, value| AttributeInput {
        attribute: kind.into(),
        value,
    };
    let attrs = [
        attr(A::CLASS, Unsigned(fe11_sys::CKO_PRIVATE_KEY as u64)),
        attr(A::KEY_TYPE, Unsigned(fe11_sys::CKK_EC_EDWARDS as u64)),
        attr(A::TOKEN, Boolean(false)),
        attr(A::PRIVATE, Boolean(true)),
        attr(A::SENSITIVE, Boolean(true)),
        attr(A::EXTRACTABLE, Boolean(false)),
        attr(A::SIGN, Boolean(true)),
        attr(A::ALWAYS_AUTHENTICATE, Boolean(true)),
        attr(A::EC_PARAMS, Bytes(b"\x13\x0cedwards25519")),
        attr(A::ID, Bytes(&spec.key.id)),
        attr(A::LABEL, Bytes(spec.key.label.as_bytes())),
        attr(A::VALUE, Bytes(&seed)),
    ];
    let _owner = s.create_native_object(&attrs, None)?;
    let key = s.find_introduced_signing_key(spec, &public)?;
    let input = |pin, nonce| {
        let mut req = request(
            BindingSigner::Introduced(&key, SigningRequest::Ed25519),
            &public,
            nonce,
            &engine,
        );
        req.authentication = Some(ContextAuthentication::login(SecretPin::new(pin)));
        req
    };
    let logins = || *m.call_counts().unwrap().get("C_Login").unwrap_or(&0);
    let baseline = logins();
    let pin = std::env::var("FE11_BINDING_USER_PIN").unwrap().into_bytes();
    let proof = positive(
        &s,
        &m,
        input(pin, challenge(&s)?),
        fe11_sys::CKM_EDDSA as u64,
        None,
    );
    assert!(proof.profile().context_login());
    assert_eq!(logins(), baseline + 1);
    let before = count(&m)?;
    // Provisioning uses an ASCII hexadecimal PIN, so this cannot equal it.
    let error = s
        .verify_key_binding(input(vec![b'z'; 16], challenge(&s)?), None)
        .err()
        .expect("context login refusal");
    assert_eq!(error.stage(), BindingStage::Signing);
    assert_eq!(error.sign_state(), BindingSignState::Attempted);
    assert_eq!(logins(), baseline + 2);
    assert_eq!(count(&m)?, (before.0 + 1, before.1));
    assert!(
        matches!(error.cause(),Error::Native{function:"C_Login",code,..} if *code==fe11_sys::CKR_PIN_INCORRECT as u64)
    );
    s.logout()?;
    s.close()?;
    m.close()
}
