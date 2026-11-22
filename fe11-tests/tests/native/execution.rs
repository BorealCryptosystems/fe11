// SPDX-License-Identifier: Apache-2.0
//! Dispatch a selected native scenario and preserve its observation report.
use super::*;

pub(super) fn execute() -> io::Result<bool> {
    let args = match arguments::parse() {
        Ok(args) => args,
        Err(category) => {
            eprintln!("worker_input:{category}");
            return Ok(false);
        }
    };
    let mut report = Report::new(
        io::stdout().lock(),
        &args.case,
        &args.source_digest,
        &args.recipe_digest,
        &args.module_digest,
    )?;
    let mut pins = match credentials::read(&mut io::stdin().lock(), credentials::MAXIMUM_PIN_BYTES)
    {
        Ok(pins) => pins,
        Err(_) => {
            report.observation(
                Phase::Setup,
                "credential_frames",
                Producer::Supervisor,
                Observation::Boolean(false),
            )?;
            return report.finish(
                PhaseResult::Failed,
                PhaseResult::NotExecuted,
                PhaseResult::NotExecuted,
            );
        }
    };
    if args.mode == "provision" {
        return provision::execute(&args.config, &mut pins, report);
    }
    if args.mode == "algorithm-probe" {
        let result = algorithm_probe::run(&args.config, &mut pins, &args.case);
        if let Err(error) = &result.body {
            outcome::record(&mut report, Phase::Setup, error)?;
        }
        for error in &result.cleanup {
            outcome::record(&mut report, Phase::Cleanup, error)?;
        }
        return report.finish_preparation(
            if result.body.is_ok() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
            if result.cleanup.is_empty() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
        );
    }
    if args.mode == "catalog-probe" {
        let result = catalog_probe::run(&args.config, &args.vector, &mut report)?;
        if let Err(error) = &result.body {
            outcome::record(&mut report, Phase::Setup, error)?;
        }
        for error in &result.cleanup {
            outcome::record(&mut report, Phase::Cleanup, error)?;
        }
        return report.finish_preparation(
            if result.body.is_ok() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
            if result.cleanup.is_empty() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
        );
    }
    if args.mode == "discovery-probe" {
        let result = discovery_probe::run(&args.config, &mut report)?;
        if let Err(error) = &result {
            outcome::record(&mut report, Phase::Setup, error)?;
        }
        return report.finish_preparation(
            if result.is_ok() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
            PhaseResult::Passed,
        );
    }
    if args.mode == "observer-control" {
        let result = direct_digest::run(&args.config, &mut report)?;
        if let Err(error) = &result.body {
            outcome::record(&mut report, Phase::Body, error)?;
        }
        for error in &result.cleanup {
            outcome::record(&mut report, Phase::Cleanup, error)?;
        }
        // An observer control is a prerequisite, not a Fe11 test verdict.
        return report.finish_preparation(
            if result.body.is_ok() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
            if result.cleanup.is_empty() {
                PhaseResult::Passed
            } else {
                PhaseResult::Failed
            },
        );
    }
    if args.mode == "discovery-contract" {
        return discovery_contract::execute(&args.config, &args.vector, report);
    }
    if args.mode == "initialization-contract" {
        return initialization_contract::execute(&args.config, &args.vector, report);
    }
    if args.mode == "session-contract" {
        return session_contract::execute(&args.config, &args.vector, &pins, report);
    }
    if args.mode == "pin-contract" {
        return pin_contract::execute(&args.config, &args.vector, &pins, report);
    }
    if args.mode == "token-label-contract" {
        return token_label_contract::execute(&args.config, &args.vector, &pins, report);
    }
    if args.mode == "interface-contract" {
        return interface_contract::execute(&args.config, &args.vector, report);
    }
    if args.mode == "runtime-successor" {
        return runtime_successor::execute(&args.config, &args.vector, &pins, report);
    }
    if args.mode == "builder-runtime-choices" {
        return builder_runtime_choices::execute(&args.config, &args.vector, report);
    }
    if args.mode == "cross-runtime-guard" {
        return cross_runtime_guard::execute(&args.config, &args.vector, report);
    }
    if args.mode == "borrowed-client" {
        return borrowed_client::execute(&args.config, report);
    }
    if args.mode == "engine-choices" {
        return engine_choices::execute(&args.config, &args.vector, report);
    }
    if args.mode == "builder-choices" {
        return builder_choices::execute(&args.config, &args.vector, report);
    }
    if args.mode == "builder-observation" {
        return builder_observations::execute(&args.config, &args.vector, report);
    }
    if args.mode == "module-boundary" {
        return module_boundaries::execute(&args.config, &args.vector, report);
    }
    if args.mode == "foreign-slot-guard" {
        return foreign_session::execute_other_token(&args.config, &pins, report);
    }
    if args.mode == "foreign-session" {
        return foreign_session::execute(&args, &pins, report);
    }
    if args.mode == "foreign-event-guard" {
        return foreign_event_guard::execute(&args.config, report);
    }
    if args.mode == "foreign-callback" {
        return foreign_callback::execute(&args.config, &args.vector, report);
    }
    if args.mode == "foreign-info" {
        return foreign_info::execute(&args.config, &args.vector, report);
    }
    if args.mode == "shared-module" {
        return module_controls::execute_shared(&args.config, &args.vector, report);
    }
    if args.mode == "module-accessor" {
        return module_accessors::execute(&args.config, &args.vector, report);
    }
    let mut budgets = configuration::Budgets::ordinary();
    if args.mode == "import-encoding" {
        budgets.input_bytes = 32768;
    }
    if args.mode == "input-guard" {
        budgets.parts = 1;
        budgets.input_bytes = 3;
    }
    if args.mode == "authenticated-transport-guard" {
        return authenticated_transport_guard::open(&args.config, &args.vector, &budgets, report);
    }
    let module = match args.config.open(&budgets) {
        Ok(module) => module,
        Err(error) => {
            outcome::record(&mut report, Phase::Setup, &error.into())?;
            return report.finish(
                PhaseResult::Failed,
                PhaseResult::NotExecuted,
                PhaseResult::NotExecuted,
            );
        }
    };
    report.observation(
        Phase::Setup,
        "module_opened",
        Producer::Fe11Local,
        Observation::Boolean(true),
    )?;
    if args.mode == "ecdsa-encoding" {
        return ecdsa_encoding::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "ecdsa-vector" {
        return ecdsa_vector::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "dsa-vector" {
        return dsa_vector::execute(module, &args.config, &args.vector, report);
    }
    if matches!(
        args.mode.as_str(),
        "key-wrap-vector" | "key-wrap-controlled"
    ) {
        return key_wrap_vector::execute(
            module,
            &args.config,
            &args.vector,
            args.mode == "key-wrap-controlled",
            report,
        );
    }
    if args.mode == "oaep-encrypt" {
        return oaep_encrypt::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "oaep-vector" {
        return oaep_vector::execute(module, &args.config, &args.vector, report);
    }
    if matches!(
        args.mode.as_str(),
        "ticket-family" | "ticket-identity" | "ticket-boundary"
    ) {
        return ticket_family::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "rsa-vector" {
        return rsa_vector::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "digest-transition" {
        return digest_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "edwards-negative" {
        return edwards_negative::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "generation-vector" {
        return generation_vector::execute(module, &args.config, &args.vector, &pins, report);
    }
    if matches!(args.mode.as_str(), "pqc-vector" | "pqc-random") {
        return single_key_case::execute::<pqc_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if matches!(
        args.mode.as_str(),
        "dsa-import-identity" | "dh-import-identity" | "dh-public-import"
    ) {
        return domain_identity::execute(module, &args, report);
    }
    if args.mode == "classical-sign" {
        return single_key_case::execute::<classical_sign_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "dh-usage-denied" || args.mode == "dh-template-denied" {
        return derive_negative::execute::<dh_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            args.mode == "dh-usage-denied",
            report,
        );
    }
    if args.mode == "ecdh-usage-denied" || args.mode == "ecdh-template-denied" {
        return derive_negative::execute::<ecdh_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            args.mode == "ecdh-usage-denied",
            report,
        );
    }
    if args.mode == "derive-usage-negative" || args.mode == "derive-template-negative" {
        return derive_negative::execute::<encrypt_data_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            args.mode == "derive-usage-negative",
            report,
        );
    }
    if matches!(
        args.mode.as_str(),
        "encrypt-data-vector" | "dh-vector" | "ecdh-vector" | "concatenation-values"
    ) {
        return derived_value_case::dispatch(module, &args, report);
    }
    if args.mode == "typed-selection" {
        return typed_selection::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "batch-state" {
        return batch_state::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "pqc-import-guard" {
        return pqc_import_guard::execute(module, &args.config, &args.vector, report);
    }

    if args.mode == "ecdh-invalid" {
        return ecdh_invalid::execute(module, &args.config, &args.vector, report);
    }

    if args.mode == "gcm-usage" {
        return single_key_case::execute::<gcm_usage::Usage, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "gcm-parameters" {
        return single_key_case::execute::<gcm_parameters::Case, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "gcm-vector" {
        return single_key_case::execute::<gcm_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "rsa-changed-signature" {
        return single_key_case::execute::<rsa_changed_signature::Changed, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "ticket-owner-identity" {
        return ticket_identity::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "des-parity" {
        return des_parity::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "cipher-usage" {
        return cipher_usage::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "generation-negative" {
        return generation_negative::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "recovery-record" {
        return recovery_record::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "record-parser" {
        return record_parser::execute(module, &args.vector, report);
    }
    if args.mode == "public-guard" {
        return public_guard::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "object-transition" {
        return object_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "ticket-state-guard" {
        return ticket_state_guard::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "direct-material" {
        return direct_material::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "direct-generation" {
        return direct_generation::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "symmetric-guards" {
        return symmetric_guards::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "unsupported-lifecycle" {
        return unsupported_lifecycle::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "pqc-signing-guard" {
        return pqc_signing_guard::execute(module, &args.config, &pins, report);
    }
    if args.mode == "aead-input-guards" {
        return aead_input_guards::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "digest-key-identity" {
        return digest_key_identity::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "mechanism-request-guard" {
        return mechanism_request_guard::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "agreement-input-guards" {
        return agreement_input_guards::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "drain-ticket-identity" {
        return drain_ticket_identity::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "token-drain-session" {
        return token_drain_session::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "pqc-verification-guards" {
        return pqc_verification_guards::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "generated-aes" {
        return generated_aes::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "session-conversion" {
        return session_conversion::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "signing-guards" {
        return signing_guards::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "verification-guards" {
        return verification_guards::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "module-controls" || args.mode == "active-pair" {
        return module_controls::execute(module, &args.config, &args.vector, &args.mode, report);
    }
    if args.mode == "advanced-setting" {
        return advanced_settings::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "retained-cipher" || args.mode == "retained-signature" {
        return retained_crypto::execute(
            module,
            &args.config,
            &args.vector,
            args.mode == "retained-signature",
            &pins,
            report,
        );
    }
    if args.mode == "oaep-encrypt-denied" {
        return single_key_case::execute::<oaep_usage::Usage<true>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "oaep-decrypt-denied" {
        return single_key_case::execute::<oaep_usage::Usage<false>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "retained-digest" {
        return retained_digest::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "digest-live-alias" {
        return digest_live_alias::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "oaep-destination-guard" {
        return oaep_destination_guard::execute(module, &args.config, &pins, report);
    }
    if args.mode == "oaep-reference-guard" {
        return oaep_reference_guard::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "admission-family" {
        return admission_family::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "module-lifecycle" {
        return module_lifecycle::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "legacy-contract" {
        return legacy_contract::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "admission-scope" {
        return admission_scope::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "input-guard" {
        return input_guard::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "digest-family-view" {
        return digest_family_views::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "digest-ticket-cipher" {
        return digest_ticket_cipher::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "generation-transition" {
        return generation_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "binary-generation" {
        return binary_generation::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "aes-entry-guard" {
        return aes_entry_guard::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "rsa-wrap-negative" {
        return rsa_wrap_negative::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "rsa-unwrap-negative" {
        return rsa_unwrap_negative::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "transport-negative" {
        return transport_negative::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "concatenation-negative" {
        return concatenation_negative::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "classical-changed" {
        return single_key_case::execute::<classical_changed_signature::Changed, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "classical-sign-denied" {
        return single_key_case::execute::<classical_usage::Usage<true>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "classical-verify-denied" {
        return single_key_case::execute::<classical_usage::Usage<false>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if extension_cases::accepts(&args.mode) {
        return extension_cases::execute(module, &args, &pins, report);
    }
    if args.mode == "single-part-guard-0" {
        return single_key_case::execute::<single_part_guard::Guard<0>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "single-part-guard-1" {
        return single_key_case::execute::<single_part_guard::Guard<1>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "single-part-guard-2" {
        return single_key_case::execute::<single_part_guard::Guard<2>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "single-part-guard-3" {
        return single_key_case::execute::<single_part_guard::Guard<3>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "single-part-guard-4" {
        return single_key_case::execute::<single_part_guard::Guard<4>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "single-part-guard-5" {
        return single_key_case::execute::<single_part_guard::Guard<5>, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "attribute-guard" {
        return single_key_case::execute::<attribute_guard::Nested, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "rsa-negative" {
        return single_key_case::execute::<rsa_negative::Negative, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "rsa-usage" {
        return single_key_case::execute::<rsa_usage::Usage, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "gcm-withholding" {
        return single_key_case::execute::<gcm_withholding::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "edwards-vector" {
        return single_key_case::execute::<edwards_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "rsa-known" {
        return single_key_case::execute::<rsa_known_fixture::Vector, _>(
            module,
            &args.config,
            &args.vector,
            report,
        );
    }
    if args.mode == "rsa-domain" {
        return rsa_domain::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "pin-admission" {
        return pin_admission::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "search-transition" {
        return search_vector::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "search-population" {
        return search_population::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "digest-refused" {
        return digest_refused::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "digest-capacity" {
        return digest_capacity::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "cipher-batch-transition" {
        return cipher_batch_transition::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "import-encoding" {
        return import_encoding::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "aead-preinit" {
        return aead_preinit::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "absent-mechanism" {
        return absent_mechanism::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "kem-lifecycle" {
        return kem_lifecycle::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "kem-import" {
        return kem_import::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "kem-vector" {
        return kem_vector::execute(module, &args.config, &args.vector, report);
    }
    if matches!(
        args.mode.as_str(),
        "mac-transition"
            | "rsa-transition"
            | "pqc-transition"
            | "edwards-transition"
            | "ecdsa-transition"
            | "single-signature-transition"
    ) {
        return signature_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "dual-cbc" {
        return dual_cbc::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "gcm-transition" {
        return gcm_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "cipher-transition" {
        return cipher_transition::execute(module, &args.config, &args.vector, &pins, report);
    }
    if matches!(
        args.mode.as_str(),
        "context-login"
            | "context-wrong-pin"
            | "context-local-guards"
            | "context-missing-login"
            | "context-pss-login"
    ) {
        return context_login::execute(
            module,
            &args.config,
            &args.vector,
            &pins,
            &args.mode,
            report,
        );
    }
    if args.mode == "object-contract" {
        return object_contract::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "random-contract" {
        return random_contract::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "authentication-state" {
        return authentication_state::execute(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "authentication-admission" {
        return authentication_admission::execute(
            module,
            &args.config,
            &args.vector,
            &pins,
            report,
        );
    }
    if args.mode == "cipher-vector" {
        return cipher_vector::run(module, &args.config, &args.vector, &pins, report);
    }
    if args.mode == "mac-equivalence" {
        return mac_equivalence::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "mac-vector" {
        return mac_vector::execute(module, &args.config, &args.vector, report);
    }
    if args.mode == "digest-cancel" {
        return digest_cancel::execute(module, &args.config, &args.vector, &pins, report);
    }
    let result = if args.mode == "digest-stream" {
        digest_stream::run(&module, &args.config, &args.vector, &mut report)?
    } else {
        digest_vector::run(&module, &args.config, &args.vector)
    };
    digest_vector::finish(module, result, report)
}
