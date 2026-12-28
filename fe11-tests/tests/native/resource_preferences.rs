// SPDX-License-Identifier: Apache-2.0
//! Inherited preferences, explicit overrides and the module's independent ceiling.
use super::{module_controls, select_token, Budgets, Configuration, Failure, Report};
use fe11::*;
use std::{
    io::{self, Write},
    num::NonZeroUsize,
};

fn choices(value: &ResourceDefaults) -> ([usize; 16], Option<usize>) {
    (
        [
            value.templates.maximum_depth,
            value.templates.maximum_attributes,
            value.templates.maximum_value_bytes,
            value.search.batch_size.get(),
            value.flat_batch_bytes,
            value.otp.maximum_parameters,
            value.otp.maximum_value_bytes,
            value.records.bytes,
            value.records.messages,
            value.records.fragments,
            value.interface_inventory.interfaces,
            value.interface_inventory.attempts,
            value.interface_inventory.name_bytes,
            value.interface_inventory.total_name_bytes,
            value.state_capture_bytes,
            value.maximum_output,
        ],
        value.search.maximum_objects,
    )
}

fn input(value: InputLimits) -> (usize, usize) {
    (value.maximum_parts, value.maximum_total_bytes)
}

fn refuse(
    result: Result<PreparedDigest>,
    reason: ClassicalSignaturesRejection,
) -> std::result::Result<(), Failure> {
    match result {
        Err(Error::Rejected(RejectionReason::ClassicalSignatures(actual), _))
            if actual == reason =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
        Ok(_) => Err(Failure::Oracle("resource_override_admitted_input")),
    }
}

pub(super) fn execute<W: Write>(
    config: &Configuration,
    maximum: usize,
    report: Report<W>,
) -> io::Result<bool> {
    let mut budgets = Budgets::ordinary();
    budgets.sessions = 1;
    budgets.parts = 1;
    budgets.input_bytes = maximum;
    let expected = choices(&config.options(&budgets).resources);
    let mut module = None;
    let mut session = None;
    let mut advanced = None;
    let mut baseline = None;
    let setup = (|| -> std::result::Result<(), Failure> {
        module = Some(config.open(&budgets)?);
        let owner = module.as_ref().ok_or(Failure::Input("preference_module"))?;
        baseline = Some(owner.resource_status()?);
        let token = select_token(owner, &config.label).ok_or(Failure::Input("preference_token"))?;
        session = Some(owner.select(&token)?.open_session(true)?);
        Ok(())
    })();
    let body = (|| -> std::result::Result<(), Failure> {
        if setup.is_err() {
            return Ok(());
        }
        let owner = module.as_ref().ok_or(Failure::Input("preference_module"))?;
        let active = session
            .as_ref()
            .ok_or(Failure::Input("preference_session"))?;
        if choices(owner.resource_defaults()) != expected
            || choices(active.resource_defaults()) != expected
            || input(owner.input_defaults()) != (1, maximum)
            || input(active.input_defaults()) != (1, maximum)
        {
            return Err(Failure::Oracle("inherited_resource_preferences"));
        }
        let empty = ResourceOverrides::default();
        let unrelated = ResourceOverrides {
            templates: Some(AttributeTemplateLimits {
                maximum_depth: 0,
                maximum_attributes: 0,
                maximum_value_bytes: 0,
            }),
            search: Some(SearchPlan {
                maximum_objects: Some(0),
                batch_size: NonZeroUsize::MIN,
            }),
            flat_batch_bytes: Some(0),
            otp: Some(NativeOtpLimits {
                maximum_parameters: 0,
                maximum_value_bytes: 0,
            }),
            records: Some(RecordLimits {
                bytes: 0,
                messages: 0,
                fragments: 0,
            }),
            interface_inventory: Some(InterfaceInventoryLimits {
                interfaces: 0,
                attempts: 0,
                name_bytes: 0,
                total_name_bytes: 0,
            }),
            state_capture_bytes: Some(0),
            maximum_output: Some(0),
            ..ResourceOverrides::default()
        };
        // SHA-256 of abc, the same known-answer value used by the existing session control.
        let expected_digest = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        for resources in [None, Some(&empty), Some(&unrelated)] {
            let digest = active.digest_multipart(HashAlgorithm::Sha256, &[b"abc"], resources)?;
            if digest.as_bytes() != expected_digest {
                return Err(Failure::Oracle("inherited_digest_answer"));
            }
        }
        let calls = owner.call_counts()?;
        let quota = owner.resource_status()?;
        for bytes in [0, 2] {
            let resources = ResourceOverrides {
                input: Some(InputLimits {
                    maximum_parts: 1,
                    maximum_total_bytes: bytes,
                }),
                ..ResourceOverrides::default()
            };
            refuse(
                active.digest_multipart(HashAlgorithm::Sha256, &[b"abc"], Some(&resources)),
                ClassicalSignaturesRejection::CryptoTotalCeiling,
            )?;
        }
        let too_large = ResourceOverrides {
            input: Some(InputLimits {
                maximum_parts: 1,
                maximum_total_bytes: maximum + 1,
            }),
            ..ResourceOverrides::default()
        };
        refuse(
            active.digest_multipart(HashAlgorithm::Sha256, &[b"abc"], Some(&too_large)),
            ClassicalSignaturesRejection::CryptoInputCeilings,
        )?;
        if owner.call_counts()? != calls
            || owner.resource_status()? != quota
            || choices(owner.resource_defaults()) != expected
            || input(active.input_defaults()) != (1, maximum)
        {
            return Err(Failure::Oracle("override_mutated_owner_or_dispatched"));
        }
        advanced = Some(
            session
                .take()
                .ok_or(Failure::Input("preference_session"))?
                .into_advanced()?,
        );
        let active = advanced
            .as_ref()
            .ok_or(Failure::Input("preference_advanced"))?;
        if choices(active.resource_defaults()) != expected
            || input(active.input_defaults()) != (1, maximum)
        {
            return Err(Failure::Oracle("advanced_resource_preferences"));
        }
        match active.close()? {
            AdvancedCloseStatus::Complete => (),
            AdvancedCloseStatus::Pending => {
                return Err(Failure::Oracle("preference_cleanup_pending"))
            }
        }
        drop(advanced.take());
        if Some(owner.resource_status()?) != baseline {
            return Err(Failure::Oracle("preference_credits_not_restored"));
        }
        Ok(())
    })();
    let mut cleanup = Vec::new();
    if let Some(active) = &advanced {
        match active.close() {
            Ok(AdvancedCloseStatus::Complete) => (),
            Ok(AdvancedCloseStatus::Pending) => {
                cleanup.push(Failure::Oracle("preference_cleanup_pending"))
            }
            Err(error) => cleanup.push(error.into()),
        }
    }
    drop(advanced);
    if let Some(active) = &session {
        if let Err(error) = active.close() {
            cleanup.push(error.into());
        }
    }
    drop(session);
    if let Some(owner) = &module {
        if let Err(error) = owner.close() {
            cleanup.push(error.into());
        }
    }
    drop(module);
    module_controls::finish(report, setup, body, cleanup)
}
