// SPDX-License-Identifier: Apache-2.0
//! Resolve the signer and the independent verifier from one request.
use super::*;
use fe11_verify_engine_api::{self as api, eddsa_instance, scheme, Bytes};

pub(super) enum Signer<'a> {
    Standard(&'a SigningKey, SigningRequest),
    Introduced(&'a IntroducedSigningKey, SigningRequest),
    Digest(&'a ObjectRef, PssParams),
}

fn hash_name(hash: HashAlgorithm) -> &'static [u8] {
    use HashAlgorithm::*;
    match hash {
        Sha224 => b"SHA224",
        Sha256 => b"SHA256",
        Sha384 => b"SHA384",
        Sha512 => b"SHA512",
        Sha3_224 => b"SHA3-224",
        Sha3_256 => b"SHA3-256",
        Sha3_384 => b"SHA3-384",
        Sha3_512 => b"SHA3-512",
    }
}

fn mismatch() -> Error {
    Error::rejected(crate::RejectionReason::ClassicalSignatures(
        crate::ClassicalSignaturesRejection::ClassicalPublicRepresentationMismatch,
    ))
}

impl Signer<'_> {
    fn profile(&self, spki: &[u8], login: bool) -> Result<BindingProfile> {
        let parsed = super::super::signing::classical_public_algorithm(spki)?;
        let (route, algorithm, request) = match self {
            Self::Standard(k, r) => (BindingRoute::Classical, k.binding_algorithm(), *r),
            Self::Introduced(k, r) => (BindingRoute::Introduced, k.binding_algorithm(), *r),
            Self::Digest(k, p) => {
                let parameters = RsaPssParameters::from_native(&p.checked()?)?;
                if parsed
                    != (ClassicalKeyAlgorithm::Rsa {
                        bits: k.identity.modulus_bits,
                    })
                {
                    return Err(mismatch());
                }
                return Ok(BindingProfile {
                    route: BindingRoute::Digest32,
                    algorithm: BindingAlgorithm::RsaPss(parameters),
                    mechanism: fe11_sys::CKM_RSA_PKCS_PSS as u64,
                    execution: None,
                    context: None,
                    login,
                });
            }
        };
        if parsed != algorithm {
            return Err(mismatch());
        }
        algorithm.validate_profiles(&[request.profile()])?;
        let mut context = None;
        let selected = match request {
            SigningRequest::Ecdsa { hash, .. } => {
                let ClassicalKeyAlgorithm::Ecdsa(curve) = algorithm else {
                    return Err(mismatch());
                };
                BindingAlgorithm::Ecdsa(curve, hash)
            }
            SigningRequest::RsaPkcs1 { hash, .. } => BindingAlgorithm::RsaPkcs1(hash),
            SigningRequest::RsaPss { parameters, .. } => BindingAlgorithm::RsaPss(parameters),
            SigningRequest::Ed25519 => BindingAlgorithm::EdDsa(EdDsaVariant::Ed25519),
            SigningRequest::Ed448 => BindingAlgorithm::EdDsa(EdDsaVariant::Ed448),
            SigningRequest::EdDsa(p) => {
                context = Some(fingerprint(p.context()));
                BindingAlgorithm::EdDsa(p.variant())
            }
        };
        Ok(BindingProfile {
            algorithm: selected,
            route,
            mechanism: request.mechanism()? as u64,
            execution: request.hash_request().map(|(_, via)| via),
            context,
            login,
        })
    }
    fn context(&self) -> Option<&[u8]> {
        match self {
            Self::Standard(_, SigningRequest::EdDsa(p))
            | Self::Introduced(_, SigningRequest::EdDsa(p)) => Some(p.context()),
            _ => None,
        }
    }
}

/// Keep the input lifetimes here. Raw ABI pointers are built only for the
/// duration of a synchronous probe or verification.
struct Check<'a> {
    key: &'a [u8],
    profile: &'a BindingProfile,
    context: Option<&'a [u8]>,
}
impl Check<'_> {
    fn request(&self) -> Result<api::VerificationRequest> {
        let mut req = api::VerificationRequest {
            key_format: api::key_format::SPKI_DER,
            key: Bytes::from_slice(self.key),
            scheme: 0,
            algorithm: Bytes::EMPTY,
            digest: Bytes::EMPTY,
            mgf_digest: Bytes::EMPTY,
            salt_length: 0,
            context: Bytes::EMPTY,
            message_encoding: 0,
        };
        match self.profile.algorithm {
            BindingAlgorithm::RsaPkcs1(h) => {
                req.scheme = scheme::RSA_PKCS1;
                req.algorithm = Bytes::from_slice(b"RSA");
                req.digest = Bytes::from_slice(hash_name(h));
            }
            BindingAlgorithm::RsaPss(p) => {
                req.scheme = scheme::RSA_PSS;
                req.algorithm = Bytes::from_slice(b"RSA");
                req.digest = Bytes::from_slice(hash_name(p.hash));
                req.mgf_digest = Bytes::from_slice(hash_name(p.mgf_hash));
                req.salt_length = p.salt_length.try_into().map_err(|_| mismatch())?;
            }
            BindingAlgorithm::Ecdsa(_, h) => {
                req.scheme = scheme::DIGEST_SIGNATURE;
                req.algorithm = Bytes::from_slice(b"EC");
                req.digest = Bytes::from_slice(hash_name(h));
            }
            BindingAlgorithm::EdDsa(v) => {
                use EdDsaVariant::*;
                req.algorithm = Bytes::from_slice(match v {
                    Ed25519 | Ed25519Context | Ed25519Prehash => b"ED25519",
                    Ed448 | Ed448Prehash => b"ED448",
                });
                if let Some(context) = self.context {
                    req.scheme = scheme::EDDSA;
                    req.context = Bytes::from_slice(context);
                    req.message_encoding = match v {
                        Ed25519 => eddsa_instance::ED25519,
                        Ed25519Context => eddsa_instance::ED25519_CONTEXT,
                        Ed25519Prehash => eddsa_instance::ED25519_PREHASH,
                        Ed448 => eddsa_instance::ED448,
                        Ed448Prehash => eddsa_instance::ED448_PREHASH,
                    };
                } else {
                    req.scheme = scheme::PURE_EDDSA;
                }
            }
            BindingAlgorithm::Pqc(..) => return Err(mismatch()),
        }
        Ok(req)
    }
    fn probe(&self, engine: &VerifyEngine) -> Result<()> {
        if !engine.info().verification_service {
            return Err(Error::rejected(crate::RejectionReason::VerificationEngine(
                crate::VerificationEngineRejection::VerificationEngineVerificationUnavailable,
            )));
        }
        let request = self.request()?;
        // SAFETY: every descriptor borrows a static name or a slice kept
        // alive by self. The engine cannot retain any input after this call.
        unsafe { engine.probe(&request) }
    }
    fn verify(&self, engine: &VerifyEngine, t: &[u8], signature: &[u8]) -> Result<bool> {
        let request = self.request()?;
        // SAFETY: the SPKI and context still borrow the same immutable
        // inputs as the probe. All slices live through the synchronous call.
        unsafe { engine.verify(&request, t, signature) }
    }
}

impl Input<'_> {
    pub(super) fn classical(self, signer: Signer<'_>) -> Checked<(BindingProfile, bool)> {
        use BindingFailure as Fail;
        self.limits(self.message).map_err(Fail::preparation)?;
        let profile = signer
            .profile(self.spki, self.authentication.is_some())
            .map_err(Fail::preparation)?;
        let check = Check {
            key: self.spki,
            profile: &profile,
            context: signer.context(),
        };
        check.probe(self.engine).map_err(Fail::preparation)?;
        let session = self.session;
        let t = self.message.as_slice();
        let limits = self.resources;
        let signature = match (&signer, self.authentication) {
            (Signer::Standard(key, request), Some(login)) => {
                session.sign_classical_with_context(key, *request, t, login, limits)
            }
            (Signer::Standard(key, request), None) => {
                session.sign_classical(key, *request, t, limits)
            }
            (Signer::Introduced(key, request), Some(login)) => {
                session.sign_introduced_with_context(key, *request, t, login, limits)
            }
            (Signer::Introduced(key, request), None) => {
                session.sign_introduced(key, *request, t, limits)
            }
            (Signer::Digest(key, params), auth) => {
                // The token receives the SHA-256 digest once. The verifier
                // receives the original transcript, as required by EVP.
                let digest =
                    crate::Digest32::from_bytes(&Sha256::digest(t)).map_err(Fail::preparation)?;
                let bytes = match auth {
                    Some(login) => session.sign_pss_with_context(key, digest, *params, login),
                    None => session.sign_pss(key, digest, *params),
                }
                .map_err(Fail::signing)?;
                let valid = check
                    .verify(self.engine, t, &bytes)
                    .map_err(Fail::verification)?;
                return Ok((profile, valid));
            }
        }
        .map_err(Fail::signing)?;
        let der;
        let bytes = if matches!(profile.algorithm, BindingAlgorithm::Ecdsa(..)) {
            der = signature.to_der().map_err(Fail::verification)?;
            der.as_slice()
        } else {
            signature.as_bytes()
        };
        let valid = check
            .verify(self.engine, t, bytes)
            .map_err(Fail::verification)?;
        Ok((profile, valid))
    }
}
