// SPDX-License-Identifier: Apache-2.0
//! Standard selector membership and exact PKCS#11 identifier mapping.
use fe11::StandardAttribute;

#[test]
fn members_and_native_identifiers() {
    let expected = [
        (StandardAttribute::AC_ISSUER, fe11_sys::CKA_AC_ISSUER as u64),
        (
            StandardAttribute::ALLOWED_MECHANISMS,
            fe11_sys::CKA_ALLOWED_MECHANISMS as u64,
        ),
        (
            StandardAttribute::ALWAYS_AUTHENTICATE,
            fe11_sys::CKA_ALWAYS_AUTHENTICATE as u64,
        ),
        (
            StandardAttribute::ALWAYS_SENSITIVE,
            fe11_sys::CKA_ALWAYS_SENSITIVE as u64,
        ),
        (
            StandardAttribute::APPLICATION,
            fe11_sys::CKA_APPLICATION as u64,
        ),
        (
            StandardAttribute::ATTR_TYPES,
            fe11_sys::CKA_ATTR_TYPES as u64,
        ),
        (
            StandardAttribute::AUTH_PIN_FLAGS,
            fe11_sys::CKA_AUTH_PIN_FLAGS as u64,
        ),
        (StandardAttribute::BASE, fe11_sys::CKA_BASE as u64),
        (
            StandardAttribute::BITS_PER_PIXEL,
            fe11_sys::CKA_BITS_PER_PIXEL as u64,
        ),
        (
            StandardAttribute::CERTIFICATE_CATEGORY,
            fe11_sys::CKA_CERTIFICATE_CATEGORY as u64,
        ),
        (
            StandardAttribute::CERTIFICATE_TYPE,
            fe11_sys::CKA_CERTIFICATE_TYPE as u64,
        ),
        (
            StandardAttribute::CHAR_COLUMNS,
            fe11_sys::CKA_CHAR_COLUMNS as u64,
        ),
        (StandardAttribute::CHAR_ROWS, fe11_sys::CKA_CHAR_ROWS as u64),
        (StandardAttribute::CHAR_SETS, fe11_sys::CKA_CHAR_SETS as u64),
        (
            StandardAttribute::CHECK_VALUE,
            fe11_sys::CKA_CHECK_VALUE as u64,
        ),
        (StandardAttribute::CLASS, fe11_sys::CKA_CLASS as u64),
        (
            StandardAttribute::COEFFICIENT,
            fe11_sys::CKA_COEFFICIENT as u64,
        ),
        (StandardAttribute::COLOR, fe11_sys::CKA_COLOR as u64),
        (StandardAttribute::COPYABLE, fe11_sys::CKA_COPYABLE as u64),
        (
            StandardAttribute::DECAPSULATE,
            fe11_sys::CKA_DECAPSULATE as u64,
        ),
        (StandardAttribute::DECRYPT, fe11_sys::CKA_DECRYPT as u64),
        (
            StandardAttribute::DEFAULT_CMS_ATTRIBUTES,
            fe11_sys::CKA_DEFAULT_CMS_ATTRIBUTES as u64,
        ),
        (StandardAttribute::DERIVE, fe11_sys::CKA_DERIVE as u64),
        (
            StandardAttribute::DERIVE_TEMPLATE,
            fe11_sys::CKA_DERIVE_TEMPLATE as u64,
        ),
        (
            StandardAttribute::DESTROYABLE,
            fe11_sys::CKA_DESTROYABLE as u64,
        ),
        (
            StandardAttribute::ECDSA_PARAMS,
            fe11_sys::CKA_ECDSA_PARAMS as u64,
        ),
        (StandardAttribute::EC_PARAMS, fe11_sys::CKA_EC_PARAMS as u64),
        (StandardAttribute::EC_POINT, fe11_sys::CKA_EC_POINT as u64),
        (
            StandardAttribute::ENCAPSULATE,
            fe11_sys::CKA_ENCAPSULATE as u64,
        ),
        (
            StandardAttribute::ENCODING_METHODS,
            fe11_sys::CKA_ENCODING_METHODS as u64,
        ),
        (StandardAttribute::ENCRYPT, fe11_sys::CKA_ENCRYPT as u64),
        (StandardAttribute::END_DATE, fe11_sys::CKA_END_DATE as u64),
        (
            StandardAttribute::EXPONENT_1,
            fe11_sys::CKA_EXPONENT_1 as u64,
        ),
        (
            StandardAttribute::EXPONENT_2,
            fe11_sys::CKA_EXPONENT_2 as u64,
        ),
        (
            StandardAttribute::EXTRACTABLE,
            fe11_sys::CKA_EXTRACTABLE as u64,
        ),
        (
            StandardAttribute::GOST28147_PARAMS,
            fe11_sys::CKA_GOST28147_PARAMS as u64,
        ),
        (
            StandardAttribute::GOSTR3410_PARAMS,
            fe11_sys::CKA_GOSTR3410_PARAMS as u64,
        ),
        (
            StandardAttribute::GOSTR3411_PARAMS,
            fe11_sys::CKA_GOSTR3411_PARAMS as u64,
        ),
        (
            StandardAttribute::HASH_OF_CERTIFICATE,
            fe11_sys::CKA_HASH_OF_CERTIFICATE as u64,
        ),
        (
            StandardAttribute::HASH_OF_ISSUER_PUBLIC_KEY,
            fe11_sys::CKA_HASH_OF_ISSUER_PUBLIC_KEY as u64,
        ),
        (
            StandardAttribute::HASH_OF_SUBJECT_PUBLIC_KEY,
            fe11_sys::CKA_HASH_OF_SUBJECT_PUBLIC_KEY as u64,
        ),
        (StandardAttribute::HAS_RESET, fe11_sys::CKA_HAS_RESET as u64),
        (
            StandardAttribute::HSS_KEYS_REMAINING,
            fe11_sys::CKA_HSS_KEYS_REMAINING as u64,
        ),
        (
            StandardAttribute::HSS_LEVELS,
            fe11_sys::CKA_HSS_LEVELS as u64,
        ),
        (
            StandardAttribute::HSS_LMOTS_TYPE,
            fe11_sys::CKA_HSS_LMOTS_TYPE as u64,
        ),
        (
            StandardAttribute::HSS_LMOTS_TYPES,
            fe11_sys::CKA_HSS_LMOTS_TYPES as u64,
        ),
        (
            StandardAttribute::HSS_LMS_TYPE,
            fe11_sys::CKA_HSS_LMS_TYPE as u64,
        ),
        (
            StandardAttribute::HSS_LMS_TYPES,
            fe11_sys::CKA_HSS_LMS_TYPES as u64,
        ),
        (
            StandardAttribute::HW_FEATURE_TYPE,
            fe11_sys::CKA_HW_FEATURE_TYPE as u64,
        ),
        (StandardAttribute::ID, fe11_sys::CKA_ID as u64),
        (StandardAttribute::ISSUER, fe11_sys::CKA_ISSUER as u64),
        (
            StandardAttribute::JAVA_MIDP_SECURITY_DOMAIN,
            fe11_sys::CKA_JAVA_MIDP_SECURITY_DOMAIN as u64,
        ),
        (
            StandardAttribute::KEY_GEN_MECHANISM,
            fe11_sys::CKA_KEY_GEN_MECHANISM as u64,
        ),
        (StandardAttribute::KEY_TYPE, fe11_sys::CKA_KEY_TYPE as u64),
        (StandardAttribute::LABEL, fe11_sys::CKA_LABEL as u64),
        (StandardAttribute::LOCAL, fe11_sys::CKA_LOCAL as u64),
        (
            StandardAttribute::MECHANISM_TYPE,
            fe11_sys::CKA_MECHANISM_TYPE as u64,
        ),
        (
            StandardAttribute::MIME_TYPES,
            fe11_sys::CKA_MIME_TYPES as u64,
        ),
        (
            StandardAttribute::MODIFIABLE,
            fe11_sys::CKA_MODIFIABLE as u64,
        ),
        (StandardAttribute::MODULUS, fe11_sys::CKA_MODULUS as u64),
        (
            StandardAttribute::MODULUS_BITS,
            fe11_sys::CKA_MODULUS_BITS as u64,
        ),
        (
            StandardAttribute::NAME_HASH_ALGORITHM,
            fe11_sys::CKA_NAME_HASH_ALGORITHM as u64,
        ),
        (
            StandardAttribute::NEVER_EXTRACTABLE,
            fe11_sys::CKA_NEVER_EXTRACTABLE as u64,
        ),
        (StandardAttribute::OBJECT_ID, fe11_sys::CKA_OBJECT_ID as u64),
        (
            StandardAttribute::OBJECT_VALIDATION_FLAGS,
            fe11_sys::CKA_OBJECT_VALIDATION_FLAGS as u64,
        ),
        (
            StandardAttribute::OTP_CHALLENGE_REQUIREMENT,
            fe11_sys::CKA_OTP_CHALLENGE_REQUIREMENT as u64,
        ),
        (
            StandardAttribute::OTP_COUNTER,
            fe11_sys::CKA_OTP_COUNTER as u64,
        ),
        (
            StandardAttribute::OTP_COUNTER_REQUIREMENT,
            fe11_sys::CKA_OTP_COUNTER_REQUIREMENT as u64,
        ),
        (
            StandardAttribute::OTP_FORMAT,
            fe11_sys::CKA_OTP_FORMAT as u64,
        ),
        (
            StandardAttribute::OTP_LENGTH,
            fe11_sys::CKA_OTP_LENGTH as u64,
        ),
        (
            StandardAttribute::OTP_PIN_REQUIREMENT,
            fe11_sys::CKA_OTP_PIN_REQUIREMENT as u64,
        ),
        (
            StandardAttribute::OTP_SERVICE_IDENTIFIER,
            fe11_sys::CKA_OTP_SERVICE_IDENTIFIER as u64,
        ),
        (
            StandardAttribute::OTP_SERVICE_LOGO,
            fe11_sys::CKA_OTP_SERVICE_LOGO as u64,
        ),
        (
            StandardAttribute::OTP_SERVICE_LOGO_TYPE,
            fe11_sys::CKA_OTP_SERVICE_LOGO_TYPE as u64,
        ),
        (StandardAttribute::OTP_TIME, fe11_sys::CKA_OTP_TIME as u64),
        (
            StandardAttribute::OTP_TIME_INTERVAL,
            fe11_sys::CKA_OTP_TIME_INTERVAL as u64,
        ),
        (
            StandardAttribute::OTP_TIME_REQUIREMENT,
            fe11_sys::CKA_OTP_TIME_REQUIREMENT as u64,
        ),
        (
            StandardAttribute::OTP_USER_FRIENDLY_MODE,
            fe11_sys::CKA_OTP_USER_FRIENDLY_MODE as u64,
        ),
        (
            StandardAttribute::OTP_USER_IDENTIFIER,
            fe11_sys::CKA_OTP_USER_IDENTIFIER as u64,
        ),
        (StandardAttribute::OWNER, fe11_sys::CKA_OWNER as u64),
        (
            StandardAttribute::PARAMETER_SET,
            fe11_sys::CKA_PARAMETER_SET as u64,
        ),
        (StandardAttribute::PIXEL_X, fe11_sys::CKA_PIXEL_X as u64),
        (StandardAttribute::PIXEL_Y, fe11_sys::CKA_PIXEL_Y as u64),
        (StandardAttribute::PRIME, fe11_sys::CKA_PRIME as u64),
        (StandardAttribute::PRIME_1, fe11_sys::CKA_PRIME_1 as u64),
        (StandardAttribute::PRIME_2, fe11_sys::CKA_PRIME_2 as u64),
        (
            StandardAttribute::PRIME_BITS,
            fe11_sys::CKA_PRIME_BITS as u64,
        ),
        (StandardAttribute::PRIVATE, fe11_sys::CKA_PRIVATE as u64),
        (
            StandardAttribute::PRIVATE_EXPONENT,
            fe11_sys::CKA_PRIVATE_EXPONENT as u64,
        ),
        (
            StandardAttribute::PROFILE_ID,
            fe11_sys::CKA_PROFILE_ID as u64,
        ),
        (
            StandardAttribute::PUBLIC_CRC64_VALUE,
            fe11_sys::CKA_PUBLIC_CRC64_VALUE as u64,
        ),
        (
            StandardAttribute::PUBLIC_EXPONENT,
            fe11_sys::CKA_PUBLIC_EXPONENT as u64,
        ),
        (
            StandardAttribute::PUBLIC_KEY_INFO,
            fe11_sys::CKA_PUBLIC_KEY_INFO as u64,
        ),
        (
            StandardAttribute::REQUIRED_CMS_ATTRIBUTES,
            fe11_sys::CKA_REQUIRED_CMS_ATTRIBUTES as u64,
        ),
        (
            StandardAttribute::RESET_ON_INIT,
            fe11_sys::CKA_RESET_ON_INIT as u64,
        ),
        (
            StandardAttribute::RESOLUTION,
            fe11_sys::CKA_RESOLUTION as u64,
        ),
        (
            StandardAttribute::SECONDARY_AUTH,
            fe11_sys::CKA_SECONDARY_AUTH as u64,
        ),
        (StandardAttribute::SEED, fe11_sys::CKA_SEED as u64),
        (StandardAttribute::SENSITIVE, fe11_sys::CKA_SENSITIVE as u64),
        (
            StandardAttribute::SERIAL_NUMBER,
            fe11_sys::CKA_SERIAL_NUMBER as u64,
        ),
        (StandardAttribute::SIGN, fe11_sys::CKA_SIGN as u64),
        (
            StandardAttribute::SIGN_RECOVER,
            fe11_sys::CKA_SIGN_RECOVER as u64,
        ),
        (
            StandardAttribute::START_DATE,
            fe11_sys::CKA_START_DATE as u64,
        ),
        (StandardAttribute::SUBJECT, fe11_sys::CKA_SUBJECT as u64),
        (StandardAttribute::SUBPRIME, fe11_sys::CKA_SUBPRIME as u64),
        (
            StandardAttribute::SUBPRIME_BITS,
            fe11_sys::CKA_SUBPRIME_BITS as u64,
        ),
        (
            StandardAttribute::SUB_PRIME_BITS,
            fe11_sys::CKA_SUB_PRIME_BITS as u64,
        ),
        (
            StandardAttribute::SUPPORTED_CMS_ATTRIBUTES,
            fe11_sys::CKA_SUPPORTED_CMS_ATTRIBUTES as u64,
        ),
        (StandardAttribute::TOKEN, fe11_sys::CKA_TOKEN as u64),
        (StandardAttribute::TRUSTED, fe11_sys::CKA_TRUSTED as u64),
        (
            StandardAttribute::TRUST_CLIENT_AUTH,
            fe11_sys::CKA_TRUST_CLIENT_AUTH as u64,
        ),
        (
            StandardAttribute::TRUST_CODE_SIGNING,
            fe11_sys::CKA_TRUST_CODE_SIGNING as u64,
        ),
        (
            StandardAttribute::TRUST_EMAIL_PROTECTION,
            fe11_sys::CKA_TRUST_EMAIL_PROTECTION as u64,
        ),
        (
            StandardAttribute::TRUST_IPSEC_IKE,
            fe11_sys::CKA_TRUST_IPSEC_IKE as u64,
        ),
        (
            StandardAttribute::TRUST_OCSP_SIGNING,
            fe11_sys::CKA_TRUST_OCSP_SIGNING as u64,
        ),
        (
            StandardAttribute::TRUST_SERVER_AUTH,
            fe11_sys::CKA_TRUST_SERVER_AUTH as u64,
        ),
        (
            StandardAttribute::TRUST_TIME_STAMPING,
            fe11_sys::CKA_TRUST_TIME_STAMPING as u64,
        ),
        (StandardAttribute::UNIQUE_ID, fe11_sys::CKA_UNIQUE_ID as u64),
        (StandardAttribute::UNWRAP, fe11_sys::CKA_UNWRAP as u64),
        (
            StandardAttribute::UNWRAP_TEMPLATE,
            fe11_sys::CKA_UNWRAP_TEMPLATE as u64,
        ),
        (StandardAttribute::URL, fe11_sys::CKA_URL as u64),
        (
            StandardAttribute::VALIDATION_AUTHORITY_TYPE,
            fe11_sys::CKA_VALIDATION_AUTHORITY_TYPE as u64,
        ),
        (
            StandardAttribute::VALIDATION_CERTIFICATE_IDENTIFIER,
            fe11_sys::CKA_VALIDATION_CERTIFICATE_IDENTIFIER as u64,
        ),
        (
            StandardAttribute::VALIDATION_CERTIFICATE_URI,
            fe11_sys::CKA_VALIDATION_CERTIFICATE_URI as u64,
        ),
        (
            StandardAttribute::VALIDATION_COUNTRY,
            fe11_sys::CKA_VALIDATION_COUNTRY as u64,
        ),
        (
            StandardAttribute::VALIDATION_FLAG,
            fe11_sys::CKA_VALIDATION_FLAG as u64,
        ),
        (
            StandardAttribute::VALIDATION_LEVEL,
            fe11_sys::CKA_VALIDATION_LEVEL as u64,
        ),
        (
            StandardAttribute::VALIDATION_MODULE_ID,
            fe11_sys::CKA_VALIDATION_MODULE_ID as u64,
        ),
        (
            StandardAttribute::VALIDATION_PROFILE,
            fe11_sys::CKA_VALIDATION_PROFILE as u64,
        ),
        (
            StandardAttribute::VALIDATION_TYPE,
            fe11_sys::CKA_VALIDATION_TYPE as u64,
        ),
        (
            StandardAttribute::VALIDATION_VENDOR_URI,
            fe11_sys::CKA_VALIDATION_VENDOR_URI as u64,
        ),
        (
            StandardAttribute::VALIDATION_VERSION,
            fe11_sys::CKA_VALIDATION_VERSION as u64,
        ),
        (StandardAttribute::VALUE, fe11_sys::CKA_VALUE as u64),
        (
            StandardAttribute::VALUE_BITS,
            fe11_sys::CKA_VALUE_BITS as u64,
        ),
        (StandardAttribute::VALUE_LEN, fe11_sys::CKA_VALUE_LEN as u64),
        (StandardAttribute::VERIFY, fe11_sys::CKA_VERIFY as u64),
        (
            StandardAttribute::VERIFY_RECOVER,
            fe11_sys::CKA_VERIFY_RECOVER as u64,
        ),
        (StandardAttribute::WRAP, fe11_sys::CKA_WRAP as u64),
        (
            StandardAttribute::WRAP_TEMPLATE,
            fe11_sys::CKA_WRAP_TEMPLATE as u64,
        ),
        (
            StandardAttribute::WRAP_WITH_TRUSTED,
            fe11_sys::CKA_WRAP_WITH_TRUSTED as u64,
        ),
        (
            StandardAttribute::X2RATCHET_BAG,
            fe11_sys::CKA_X2RATCHET_BAG as u64,
        ),
        (
            StandardAttribute::X2RATCHET_BAGSIZE,
            fe11_sys::CKA_X2RATCHET_BAGSIZE as u64,
        ),
        (
            StandardAttribute::X2RATCHET_BOBS1STMSG,
            fe11_sys::CKA_X2RATCHET_BOBS1STMSG as u64,
        ),
        (
            StandardAttribute::X2RATCHET_CKR,
            fe11_sys::CKA_X2RATCHET_CKR as u64,
        ),
        (
            StandardAttribute::X2RATCHET_CKS,
            fe11_sys::CKA_X2RATCHET_CKS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_DHP,
            fe11_sys::CKA_X2RATCHET_DHP as u64,
        ),
        (
            StandardAttribute::X2RATCHET_DHR,
            fe11_sys::CKA_X2RATCHET_DHR as u64,
        ),
        (
            StandardAttribute::X2RATCHET_DHS,
            fe11_sys::CKA_X2RATCHET_DHS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_HKR,
            fe11_sys::CKA_X2RATCHET_HKR as u64,
        ),
        (
            StandardAttribute::X2RATCHET_HKS,
            fe11_sys::CKA_X2RATCHET_HKS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_ISALICE,
            fe11_sys::CKA_X2RATCHET_ISALICE as u64,
        ),
        (
            StandardAttribute::X2RATCHET_NHKR,
            fe11_sys::CKA_X2RATCHET_NHKR as u64,
        ),
        (
            StandardAttribute::X2RATCHET_NHKS,
            fe11_sys::CKA_X2RATCHET_NHKS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_NR,
            fe11_sys::CKA_X2RATCHET_NR as u64,
        ),
        (
            StandardAttribute::X2RATCHET_NS,
            fe11_sys::CKA_X2RATCHET_NS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_PNS,
            fe11_sys::CKA_X2RATCHET_PNS as u64,
        ),
        (
            StandardAttribute::X2RATCHET_RK,
            fe11_sys::CKA_X2RATCHET_RK as u64,
        ),
    ];
    assert_eq!(StandardAttribute::ALL.len(), expected.len());
    for (member, identifier) in expected {
        assert_eq!(member.identifier(), identifier);
        assert_eq!(
            StandardAttribute::ALL
                .iter()
                .filter(|value| value.name() == member.name())
                .count(),
            1
        );
        let resolved = StandardAttribute::from_identifier(identifier).expect("standard attribute");
        assert_eq!(resolved.identifier(), identifier);
        assert_eq!(resolved.layout(), member.layout());
    }
}
