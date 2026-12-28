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

// The harness may run on another host after its build tree was removed.
// A private directory keeps concurrent cases separate and prevents another
// user from substituting an image between the write and the loader check.
struct TestImage(PathBuf);

impl TestImage {
    fn create() -> Self {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        let dir = loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = root.join(format!("fe11-integrity-{}-{id}", std::process::id()));
            match builder.create(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create isolated test directory: {e}"),
            }
        };
        let image = Self(dir.join("ordinary-file"));
        let mut file = std::fs::File::create_new(&image.0).expect("create test input exclusively");
        file.write_all(b"Fe11 integrity test input\n")
            .expect("write test input");
        image
    }

    fn rejected_file(&self) -> (PathBuf, [u8; 32]) {
        let contents = std::fs::read(&self.0).expect("read test input");
        let mut incorrect: [u8; 32] = Sha256::digest(contents).into();
        incorrect[0] ^= 1;
        (self.0.clone(), incorrect)
    }
}

impl Drop for TestImage {
    fn drop(&mut self) {
        let file = std::fs::remove_file(&self.0);
        let dir = std::fs::remove_dir(self.0.parent().expect("test directory"));
        if !std::thread::panicking() {
            file.expect("remove test input");
            dir.expect("remove isolated directory");
        }
    }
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
    let image = TestImage::create();
    let (module, module_sha256) = image.rejected_file();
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
    let image = TestImage::create();
    let (module, module_sha256) = image.rejected_file();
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
    let image = TestImage::create();
    let (path, expected) = image.rejected_file();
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
