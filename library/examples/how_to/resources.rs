// SPDX-License-Identifier: Apache-2.0
//! Inherited resource preferences and reusable per-call overrides.
use fe11::{HashAlgorithm, InputLimits, PreparedDigest, ResourceOverrides, Result, Session};

/// Use the module's input preference for this digest.
pub fn hash_with_module_preferences(session: &Session, message: &[u8]) -> Result<PreparedDigest> {
    session.digest(HashAlgorithm::Sha256, message, None)
}

/// Override only the input bounds; the module's existing ceilings still apply.
pub fn hash_with_selected_input_bounds(
    session: &Session,
    message: &[u8],
    selected: InputLimits,
) -> Result<PreparedDigest> {
    let resources = ResourceOverrides {
        input: Some(selected),
        ..ResourceOverrides::default()
    };
    session.digest(HashAlgorithm::Sha256, message, Some(&resources))
}
