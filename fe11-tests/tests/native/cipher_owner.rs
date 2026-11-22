// SPDX-License-Identifier: Apache-2.0
//! Both public cipher facades with identical explicit key references and limits.
use super::object_owner::Owner;
use fe11::*;

impl Owner {
    pub fn encrypt(
        &self,
        key: &NativeObjectRef,
        parameters: CipherParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        limits: InputLimits,
    ) -> Result<Ciphertext> {
        match self {
            Self::Session(session) => session.encrypt_cipher(
                CipherKeyReference::Secret(key),
                parameters,
                route,
                parts,
                Some(&fe11::ResourceOverrides {
                    input: Some(limits),
                    ..fe11::ResourceOverrides::default()
                }),
            ),
            Self::Advanced(session) => session.encrypt_cipher(
                CipherKeyReference::Secret(key),
                parameters,
                route,
                parts,
                Some(&fe11::ResourceOverrides {
                    input: Some(limits),
                    ..fe11::ResourceOverrides::default()
                }),
            ),
        }
    }

    pub fn decrypt(
        &self,
        key: &NativeObjectRef,
        parameters: CipherParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        limits: InputLimits,
    ) -> Result<UnauthenticatedCipherPlaintext> {
        match self {
            Self::Session(session) => session.decrypt_cipher(
                CipherKeyReference::Secret(key),
                parameters,
                route,
                parts,
                Some(&fe11::ResourceOverrides {
                    input: Some(limits),
                    ..fe11::ResourceOverrides::default()
                }),
            ),
            Self::Advanced(session) => session.decrypt_cipher(
                CipherKeyReference::Secret(key),
                parameters,
                route,
                parts,
                Some(&fe11::ResourceOverrides {
                    input: Some(limits),
                    ..fe11::ResourceOverrides::default()
                }),
            ),
        }
    }
}
