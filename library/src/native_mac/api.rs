// SPDX-License-Identifier: Apache-2.0
//! Public operation entry points and their existing delegations.
use super::*;

impl Session {
    /// Native MAC, preserving the explicitly chosen single/multipart route and
    /// exact input chunks. Output capacity is storage only. Native refusals are
    /// returned without a local key-size/policy check or alternative mechanism.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    /// maximum_output is ignored; explicit output_capacity remains authoritative.
    pub fn compute_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        output_capacity: usize,
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<NativeMac> {
        let _origin = crate::owners::enter(self.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut extension_diagnostics =
            crate::mechanism_extension::operation::Invocation::default();
        (self.compute_native_mac_with_diagnostics(
            key,
            parameters,
            route,
            parts,
            limits,
            output_capacity,
            authentication,
            &mut extension_diagnostics,
        ))
        .map(crate::owners::deliver)
    }

    // Internal callers supply their outer publication owner; no helper
    // return may release the credit of an error still being projected.
    pub(crate) fn compute_native_mac_with_diagnostics(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        limits: InputLimits,
        output_capacity: usize,
        authentication: Option<crate::ContextAuthentication>,
        extension_diagnostics: &mut crate::mechanism_extension::operation::Invocation,
    ) -> Result<NativeMac> {
        let mechanism = parameters.mechanism_number()?;
        let expected = parameters.expected_output_bytes()?;
        let asserted = matches!(&parameters, NativeMacParameters::Sha512TGeneral(_));
        let capacity = output_capacity;
        let (input, operation) = match route {
            MessageRoute::Single => {
                if parts.len() != 1 {
                    return Err(Error::rejected(crate::RejectionReason::NativeMac(
                        crate::NativeMacRejection::SinglePartMacRequiresOneInput,
                    )));
                }
                (
                    ExtensionInput::Sign {
                        key,
                        input: parts[0],
                        output_capacity: capacity,
                    },
                    ExtensionOperation::Sign,
                )
            }
            MessageRoute::Multipart => (
                ExtensionInput::SignMultipart {
                    key,
                    parts,
                    output_capacity: capacity,
                },
                ExtensionOperation::SignMultipart,
            ),
        };
        with_parameters(self, parameters, operation, |request| {
            operation::execute_with_sources_and_publish(
                self,
                request,
                input,
                limits,
                authentication,
                1,
                [None; 4],
                |result| {
                    if expected.is_some_and(|length| result.as_bytes().len() != length) {
                        return Err(Error::rejected(
                            crate::RejectionReason::NativeMac(crate::NativeMacRejection::NativeMacOutputLengthDiffersFromSelectedParameters),
                        ));
                    }
                    Ok(NativeMac {
                        bytes: result.bytes,
                        mechanism,
                        provenance: if asserted {
                            MechanismLayoutProvenance::CallerAssertedLayout
                        } else {
                            MechanismLayoutProvenance::StandardLayout
                        },
                    })
                },
                extension_diagnostics,
            )
        })
    }
    /// Native MAC verification. CKR_SIGNATURE_INVALID/LEN_RANGE remain native
    /// refusals; this method performs no software comparison or normalization.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    pub fn verify_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        signature: &[u8],
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<()> {
        let _origin = crate::owners::enter(self.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut extension_diagnostics =
            crate::mechanism_extension::operation::Invocation::default();
        self.verify_native_mac_with_diagnostics(
            key,
            parameters,
            route,
            parts,
            signature,
            limits,
            authentication,
            &mut extension_diagnostics,
        )
    }

    // Internal callers supply their outer publication owner; no helper
    // return may release the credit of an error still being projected.
    pub(crate) fn verify_native_mac_with_diagnostics(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        signature: &[u8],
        limits: InputLimits,
        authentication: Option<crate::ContextAuthentication>,
        extension_diagnostics: &mut crate::mechanism_extension::operation::Invocation,
    ) -> Result<()> {
        let (input, operation) = match route {
            MessageRoute::Single => {
                if parts.len() != 1 {
                    return Err(Error::rejected(crate::RejectionReason::NativeMac(
                        crate::NativeMacRejection::SinglePartMacRequiresOneInput,
                    )));
                }
                (
                    ExtensionInput::Verify {
                        key,
                        input: parts[0],
                        signature,
                    },
                    ExtensionOperation::Verify,
                )
            }
            MessageRoute::Multipart => (
                ExtensionInput::VerifyMultipart {
                    key,
                    parts,
                    signature,
                },
                ExtensionOperation::VerifyMultipart,
            ),
        };
        perform(
            self,
            parameters,
            input,
            operation,
            limits,
            authentication,
            extension_diagnostics,
        )
        .map(|_| ())
    }
    /// Verify a MAC through C_VerifySignatureInit, passing the expected
    /// bytes at Init. Single and Multipart retain their exact native calls;
    /// no fallback to C_VerifyInit or local comparison is performed.
    /// The module decides whether this standard mechanism supports the route.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    pub fn verify_signature_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        signature: &[u8],
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<()> {
        let _origin = crate::owners::enter(self.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut extension_diagnostics =
            crate::mechanism_extension::operation::Invocation::default();
        let (input, operation) = match route {
            MessageRoute::Single => {
                if parts.len() != 1 {
                    return Err(Error::rejected(crate::RejectionReason::NativeMac(
                        crate::NativeMacRejection::SinglePartMacRequiresOneInput,
                    )));
                }
                (
                    ExtensionInput::VerifySignature {
                        key,
                        input: parts[0],
                        signature,
                    },
                    ExtensionOperation::VerifySignature,
                )
            }
            MessageRoute::Multipart => (
                ExtensionInput::VerifySignatureMultipart {
                    key,
                    parts,
                    signature,
                },
                ExtensionOperation::VerifySignatureMultipart,
            ),
        };
        perform(
            self,
            parameters,
            input,
            operation,
            limits,
            authentication,
            &mut extension_diagnostics,
        )
        .map(|_| ())
    }
}

impl crate::AdvancedSession {
    /// Synchronous standard MAC through the same owner as Session.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    /// maximum_output is ignored; explicit output_capacity remains authoritative.
    pub fn compute_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        output_capacity: usize,
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<NativeMac> {
        let _origin = crate::owners::enter(self.session.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut extension_diagnostics =
            crate::mechanism_extension::operation::Invocation::default();
        (self.session.compute_native_mac_with_diagnostics(
            key,
            parameters,
            route,
            parts,
            limits,
            output_capacity,
            authentication,
            &mut extension_diagnostics,
        ))
        .map(crate::owners::deliver)
    }
    /// Synchronous verification; no asynchronous PKCS#11 operation is introduced.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    pub fn verify_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        signature: &[u8],
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<()> {
        let _origin = crate::owners::enter(self.session.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut extension_diagnostics =
            crate::mechanism_extension::operation::Invocation::default();
        self.session.verify_native_mac_with_diagnostics(
            key,
            parameters,
            route,
            parts,
            signature,
            limits,
            authentication,
            &mut extension_diagnostics,
        )
    }
    /// Verify through C_VerifySignature with the selected validation capture.
    /// Ok reports native verification success; Some contains the requested
    /// observations, while None means capture was disabled. Flags do not assert
    /// certification. Exact native refusals remain errors, without route fallback.
    /// This synchronous facade preserves context authentication and input chunks.
    /// # Resources read
    /// `input`. Other override fields have no effect.
    /// Absent fields inherit the owning module preferences.
    pub fn verify_signature_native_mac(
        &self,
        key: &NativeObjectRef,
        parameters: NativeMacParameters<'_>,
        route: MessageRoute,
        parts: &[&[u8]],
        signature: &[u8],
        authentication: Option<crate::ContextAuthentication>,
        resources: Option<&crate::ResourceOverrides>,
    ) -> Result<Option<crate::ValidationReport>> {
        let _origin = crate::owners::enter(self.session.owner_origin());
        let limits = crate::ResourceOverrides::input(resources, self.input_defaults());
        let mut signature_diagnostics = crate::advanced::signature::batch::Invocation::default();
        let (input, operation) = match route {
            MessageRoute::Single => {
                if parts.len() != 1 {
                    return Err(Error::rejected(crate::RejectionReason::NativeMac(
                        crate::NativeMacRejection::SinglePartMacRequiresOneInput,
                    )));
                }
                (
                    ExtensionInput::VerifySignature {
                        key,
                        input: parts[0],
                        signature,
                    },
                    ExtensionOperation::VerifySignature,
                )
            }
            MessageRoute::Multipart => (
                ExtensionInput::VerifySignatureMultipart {
                    key,
                    parts,
                    signature,
                },
                ExtensionOperation::VerifySignatureMultipart,
            ),
        };
        (with_parameters(&self.session, parameters, operation, |request| {
            self.execute_signature_batch(
                request,
                input,
                limits,
                authentication,
                &mut signature_diagnostics,
            )
            .map(|(_result, report)| report)
        }))
        .map(crate::owners::deliver)
    }
}
