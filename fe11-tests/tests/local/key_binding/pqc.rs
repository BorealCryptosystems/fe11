// SPDX-License-Identifier: Apache-2.0
//! Live tests for tokens supporting the six requested signature mechanisms.
use super::*;

#[test]
#[ignore = "requires an isolated ML-DSA and SLH-DSA token and a pinned verification engine"]
fn signature_profiles() -> fe11::Result<()> {
    use fe11_sys::*;
    let (m, s, engine) = authenticated_fixture()?;
    for (a, (algo, mechanisms)) in [
        (
            PqcAlgorithm::MlDsa(MlDsaParameterSet::MlDsa44),
            [CKM_ML_DSA, CKM_HASH_ML_DSA_SHA256, CKM_HASH_ML_DSA],
        ),
        (
            PqcAlgorithm::SlhDsa(SlhDsaParameterSet::Sha2_128f),
            [CKM_SLH_DSA, CKM_HASH_SLH_DSA_SHA256, CKM_HASH_SLH_DSA],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let generate = |index: u8| {
            let spec = PqcKeySpec {
                public_usages: KeyUsageRequest {
                    verify: Some(true),
                    ..KeyUsageRequest::omitted()
                },
                private_usages: KeyUsageRequest {
                    sign: Some(true),
                    ..KeyUsageRequest::omitted()
                },
                private_visibility: ObjectVisibility::Private,
                public_admission: admission(),
                private_admission: admission(),
                algorithm: algo,
                id: vec![77, a as u8, index],
                label: format!("binding-{a}-{index}"),
                persistent: false,
            };
            let policy = || MechanismAttributes {
                request: MechanismRequest::Omitted,
                admission: MechanismObservationPlan::NotRequested,
            };
            s.generate_pqc_key_pair(
                spec,
                policy(),
                policy(),
                CurrentKeyProtection {
                    sensitive: true,
                    extractable: false,
                },
                ObjectVisibility::Public,
            )
        };
        let pair = generate(1)?.observation?;
        let other = generate(2)?.observation?;
        let der = pair.public_key().to_spki()?;
        let different = other.public_key().to_spki()?;
        assert_ne!(der, different);
        let modes = [
            PqcSignatureMode::Pure,
            PqcSignatureMode::HashMessage(PqcHash::Sha256),
            PqcSignatureMode::Prehashed(PqcHash::Sha256),
        ];
        for (mode, mechanism) in modes.into_iter().zip(mechanisms) {
            for context in [b"".as_slice(), b"context".as_slice()] {
                let params = PqcSignatureParameters::new(mode, context, PqcHedging::Preferred)?;
                let signer = || BindingSigner::Pqc(pair.private(), &params);
                let receipt = positive(
                    &s,
                    &m,
                    request(signer(), &der, challenge(&s)?, &engine),
                    mechanism as u64,
                    None,
                );
                assert_eq!(
                    receipt.profile().algorithm(),
                    BindingAlgorithm::Pqc(algo, mode, PqcHedging::Preferred)
                );
                assert_eq!(
                    receipt.profile().context_fingerprint(),
                    Some((context.len(), Sha256::digest(context).into()))
                );
                let before = count(&m)?;
                let mismatch = s.verify_key_binding(
                    request(signer(), &different, challenge(&s)?, &engine),
                    None,
                );
                assert!(matches!(mismatch, Ok(BindingOutcome::Mismatch)));
                assert_eq!(count(&m)?, (before.0 + 1, before.1 + 1));
                let before = count(&m)?;
                let failure = s
                    .verify_key_binding(request(signer(), &[], challenge(&s)?, &engine), None)
                    .err()
                    .expect("invalid SPKI");
                assert_eq!(failure.stage(), BindingStage::Preparation);
                assert_eq!(failure.sign_state(), BindingSignState::NotStarted);
                assert_eq!(before, count(&m)?);
            }
        }
    }
    s.logout()?;
    s.close()?;
    m.close()
}
