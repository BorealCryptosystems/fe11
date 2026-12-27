// SPDX-License-Identifier: Apache-2.0
//! Digest mismatch must be reported before attempting to load an ordinary file.
use fe11::{
    Error, InputLimits, InterfaceSelection, ModuleConfigurationRejection, ModuleDigestMismatch,
    ModuleIntegrity, RejectionReason, VerifyEngine,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

// Reuse the native suite's explicit configuration without opening a module.
#[allow(dead_code)]
#[path = "../native/configuration.rs"]
mod configuration;

fn rejected_file() -> (PathBuf, [u8; 32]) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let contents = std::fs::read(&path).expect("the packaged manifest is available");
    let mut incorrect: [u8; 32] = Sha256::digest(contents).into();
    incorrect[0] ^= 1;
    (path, incorrect)
}

fn assert_mismatch<T>(result: fe11::Result<T>) {
    assert!(
        matches!(
            result,
            Err(Error::Rejected(
                RejectionReason::ModuleConfiguration(
                    ModuleConfigurationRejection::ModuleDigestMismatch
                ),
                _
            ))
        ),
        "a digest mismatch must precede native image loading"
    );
}

#[test]
fn required_integrity_rejects_module_before_loading() {
    let (module, module_sha256) = rejected_file();
    let config = configuration::Configuration {
        module,
        module_sha256,
        interface: InterfaceSelection::ProviderDefault,
        label: String::new(),
    };
    assert_mismatch(config.open(&configuration::Budgets::ordinary()));
}

#[test]
fn required_integrity_rejects_shared_module_before_loading() {
    let (module, module_sha256) = rejected_file();
    let config = configuration::Configuration {
        module,
        module_sha256,
        interface: InterfaceSelection::ProviderDefault,
        label: String::new(),
    };
    assert_mismatch(
        config
            .builder(&configuration::Budgets::ordinary())
            .open_shared(),
    );
}

#[test]
fn required_integrity_rejects_engine_before_loading() {
    let (path, expected) = rejected_file();
    assert_mismatch(
        VerifyEngine::builder(
            path,
            ModuleIntegrity::Sha256 {
                expected,
                on_mismatch: ModuleDigestMismatch::Refuse,
            },
            InputLimits {
                maximum_parts: 0,
                maximum_total_bytes: 0,
            },
        )
        .open(),
    );
}
