// SPDX-License-Identifier: Apache-2.0
//! Standard selector membership and exact PKCS#11 identifier mapping.
use fe11::NativeTransportMechanism;

#[test]
fn members_and_native_identifiers() {
    let expected = [
        (
            NativeTransportMechanism::AES_CBC,
            fe11_sys::CKM_AES_CBC as u64,
        ),
        (
            NativeTransportMechanism::AES_CBC_PAD,
            fe11_sys::CKM_AES_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::AES_CFB1,
            fe11_sys::CKM_AES_CFB1 as u64,
        ),
        (
            NativeTransportMechanism::AES_CFB128,
            fe11_sys::CKM_AES_CFB128 as u64,
        ),
        (
            NativeTransportMechanism::AES_CFB64,
            fe11_sys::CKM_AES_CFB64 as u64,
        ),
        (
            NativeTransportMechanism::AES_CFB8,
            fe11_sys::CKM_AES_CFB8 as u64,
        ),
        (
            NativeTransportMechanism::AES_CTS,
            fe11_sys::CKM_AES_CTS as u64,
        ),
        (
            NativeTransportMechanism::AES_ECB,
            fe11_sys::CKM_AES_ECB as u64,
        ),
        (
            NativeTransportMechanism::AES_KEY_WRAP,
            fe11_sys::CKM_AES_KEY_WRAP as u64,
        ),
        (
            NativeTransportMechanism::AES_KEY_WRAP_KWP,
            fe11_sys::CKM_AES_KEY_WRAP_KWP as u64,
        ),
        (
            NativeTransportMechanism::AES_KEY_WRAP_PAD,
            fe11_sys::CKM_AES_KEY_WRAP_PAD as u64,
        ),
        (
            NativeTransportMechanism::AES_KEY_WRAP_PKCS7,
            fe11_sys::CKM_AES_KEY_WRAP_PKCS7 as u64,
        ),
        (
            NativeTransportMechanism::AES_OFB,
            fe11_sys::CKM_AES_OFB as u64,
        ),
        (
            NativeTransportMechanism::AES_XTS,
            fe11_sys::CKM_AES_XTS as u64,
        ),
        (
            NativeTransportMechanism::ARIA_CBC,
            fe11_sys::CKM_ARIA_CBC as u64,
        ),
        (
            NativeTransportMechanism::ARIA_CBC_PAD,
            fe11_sys::CKM_ARIA_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::ARIA_ECB,
            fe11_sys::CKM_ARIA_ECB as u64,
        ),
        (
            NativeTransportMechanism::BATON_WRAP,
            fe11_sys::CKM_BATON_WRAP as u64,
        ),
        (
            NativeTransportMechanism::BLOWFISH_CBC,
            fe11_sys::CKM_BLOWFISH_CBC as u64,
        ),
        (
            NativeTransportMechanism::BLOWFISH_CBC_PAD,
            fe11_sys::CKM_BLOWFISH_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAMELLIA_CBC,
            fe11_sys::CKM_CAMELLIA_CBC as u64,
        ),
        (
            NativeTransportMechanism::CAMELLIA_CBC_PAD,
            fe11_sys::CKM_CAMELLIA_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAMELLIA_ECB,
            fe11_sys::CKM_CAMELLIA_ECB as u64,
        ),
        (
            NativeTransportMechanism::CAST128_CBC,
            fe11_sys::CKM_CAST128_CBC as u64,
        ),
        (
            NativeTransportMechanism::CAST128_CBC_PAD,
            fe11_sys::CKM_CAST128_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAST128_ECB,
            fe11_sys::CKM_CAST128_ECB as u64,
        ),
        (
            NativeTransportMechanism::CAST3_CBC,
            fe11_sys::CKM_CAST3_CBC as u64,
        ),
        (
            NativeTransportMechanism::CAST3_CBC_PAD,
            fe11_sys::CKM_CAST3_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAST3_ECB,
            fe11_sys::CKM_CAST3_ECB as u64,
        ),
        (
            NativeTransportMechanism::CAST5_CBC,
            fe11_sys::CKM_CAST5_CBC as u64,
        ),
        (
            NativeTransportMechanism::CAST5_CBC_PAD,
            fe11_sys::CKM_CAST5_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAST5_ECB,
            fe11_sys::CKM_CAST5_ECB as u64,
        ),
        (
            NativeTransportMechanism::CAST_CBC,
            fe11_sys::CKM_CAST_CBC as u64,
        ),
        (
            NativeTransportMechanism::CAST_CBC_PAD,
            fe11_sys::CKM_CAST_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CAST_ECB,
            fe11_sys::CKM_CAST_ECB as u64,
        ),
        (
            NativeTransportMechanism::CDMF_CBC,
            fe11_sys::CKM_CDMF_CBC as u64,
        ),
        (
            NativeTransportMechanism::CDMF_CBC_PAD,
            fe11_sys::CKM_CDMF_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::CDMF_ECB,
            fe11_sys::CKM_CDMF_ECB as u64,
        ),
        (
            NativeTransportMechanism::DES3_CBC,
            fe11_sys::CKM_DES3_CBC as u64,
        ),
        (
            NativeTransportMechanism::DES3_CBC_PAD,
            fe11_sys::CKM_DES3_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::DES3_ECB,
            fe11_sys::CKM_DES3_ECB as u64,
        ),
        (
            NativeTransportMechanism::DES_CBC,
            fe11_sys::CKM_DES_CBC as u64,
        ),
        (
            NativeTransportMechanism::DES_CBC_PAD,
            fe11_sys::CKM_DES_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::DES_ECB,
            fe11_sys::CKM_DES_ECB as u64,
        ),
        (
            NativeTransportMechanism::GOST28147,
            fe11_sys::CKM_GOST28147 as u64,
        ),
        (
            NativeTransportMechanism::GOST28147_ECB,
            fe11_sys::CKM_GOST28147_ECB as u64,
        ),
        (
            NativeTransportMechanism::GOST28147_KEY_WRAP,
            fe11_sys::CKM_GOST28147_KEY_WRAP as u64,
        ),
        (
            NativeTransportMechanism::IDEA_CBC,
            fe11_sys::CKM_IDEA_CBC as u64,
        ),
        (
            NativeTransportMechanism::IDEA_CBC_PAD,
            fe11_sys::CKM_IDEA_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::IDEA_ECB,
            fe11_sys::CKM_IDEA_ECB as u64,
        ),
        (
            NativeTransportMechanism::JUNIPER_WRAP,
            fe11_sys::CKM_JUNIPER_WRAP as u64,
        ),
        (
            NativeTransportMechanism::KEY_WRAP_LYNKS,
            fe11_sys::CKM_KEY_WRAP_LYNKS as u64,
        ),
        (NativeTransportMechanism::NULL, fe11_sys::CKM_NULL as u64),
        (NativeTransportMechanism::RC4, fe11_sys::CKM_RC4 as u64),
        (
            NativeTransportMechanism::RSA_PKCS,
            fe11_sys::CKM_RSA_PKCS as u64,
        ),
        (
            NativeTransportMechanism::RSA_PKCS_OAEP_TPM_1_1,
            fe11_sys::CKM_RSA_PKCS_OAEP_TPM_1_1 as u64,
        ),
        (
            NativeTransportMechanism::RSA_PKCS_TPM_1_1,
            fe11_sys::CKM_RSA_PKCS_TPM_1_1 as u64,
        ),
        (
            NativeTransportMechanism::RSA_X_509,
            fe11_sys::CKM_RSA_X_509 as u64,
        ),
        (
            NativeTransportMechanism::SEED_CBC,
            fe11_sys::CKM_SEED_CBC as u64,
        ),
        (
            NativeTransportMechanism::SEED_CBC_PAD,
            fe11_sys::CKM_SEED_CBC_PAD as u64,
        ),
        (
            NativeTransportMechanism::SEED_ECB,
            fe11_sys::CKM_SEED_ECB as u64,
        ),
        (
            NativeTransportMechanism::SKIPJACK_WRAP,
            fe11_sys::CKM_SKIPJACK_WRAP as u64,
        ),
        (
            NativeTransportMechanism::TWOFISH_CBC,
            fe11_sys::CKM_TWOFISH_CBC as u64,
        ),
        (
            NativeTransportMechanism::TWOFISH_CBC_PAD,
            fe11_sys::CKM_TWOFISH_CBC_PAD as u64,
        ),
    ];
    assert_eq!(NativeTransportMechanism::ALL.len(), expected.len());
    for (member, identifier) in expected {
        assert_eq!(member.mechanism_number(), identifier);
        assert_eq!(
            NativeTransportMechanism::ALL
                .iter()
                .filter(|value| **value == member)
                .count(),
            expected
                .iter()
                .filter(|(value, _)| *value == member)
                .count()
        );
    }
}
