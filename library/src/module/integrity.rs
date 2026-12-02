// SPDX-License-Identifier: Apache-2.0
//! Required file-digest verification at the native-code trust boundary.

use crate::{Error, Result};

/// A module-file digest mismatch always rejects loading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleDigestMismatch {
    /// Reject this module load before executing native code.
    Refuse,
}

/// Required file verification against an application-approved reference.
/// Obtain the expected digest from a trusted deployment manifest or equivalent
/// source. Computing it from an untrusted candidate file does not authenticate
/// that file. This Fe11 loading policy is additional to the PKCS#11 interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleIntegrity {
    /// Compare the opened file with the application's exact SHA-256 digest.
    Sha256 {
        /// Public digest supplied by the application from a trusted source.
        expected: [u8; 32],
        /// A mismatch must reject loading.
        on_mismatch: ModuleDigestMismatch,
    },
}

/// Successful file comparison; this does not attest native-code safety.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleDigestObservation {
    /// The opened file's digest matched the expected digest.
    Matched,
}

/// Successful comparison of the opened file before loading it.
/// A mismatch or file-read failure produces an error, never a success report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleIntegrityReport {
    selection: ModuleIntegrity,
    observation: ModuleDigestObservation,
}
impl ModuleIntegrityReport {
    /// Exact reference and required mismatch handling for this open.
    pub fn selection(&self) -> &ModuleIntegrity {
        &self.selection
    }
    /// Successful comparison, distinct from a native-code safety attestation.
    pub fn observation(&self) -> ModuleDigestObservation {
        self.observation
    }
}
impl ModuleIntegrity {
    pub(crate) fn evaluate(self, observed: [u8; 32]) -> Result<ModuleIntegrityReport> {
        let Self::Sha256 {
            expected,
            on_mismatch: ModuleDigestMismatch::Refuse,
        } = &self;
        if *expected != observed {
            return Err(Error::Rejected(
                crate::RejectionReason::ModuleConfiguration(
                    crate::ModuleConfigurationRejection::ModuleDigestMismatch,
                ),
            ));
        }
        Ok(ModuleIntegrityReport {
            selection: self,
            observation: ModuleDigestObservation::Matched,
        })
    }
}
