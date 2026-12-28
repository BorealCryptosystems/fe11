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

/// Inspect only initialized rows. An absent match never authorizes a retry.
pub fn inspect_denial(
    module: &fe11::Module,
    refusal: &fe11::ResourceRefusal,
    mut observe: impl FnMut(fe11::ResourceOwner),
) -> std::result::Result<(fe11::Coverage, fe11::Freshness, fe11::OtherOwners), fe11::OwnerQueryError>
{
    let mut rows = [None; 16];
    let mut query = fe11::OwnerQuery::for_refusal(refusal);
    loop {
        let page = module.resource_owners(query, &mut rows)?;
        for row in rows[..page.count].iter().flatten() {
            observe(*row);
        }
        match page.next() {
            Some(next) => query = next,
            None => return Ok((page.coverage, page.freshness, page.other)),
        }
    }
}

/// A cleanup failure can retain evidence on either branch. Report truncation
/// so an operator knows when to inspect deeper causes manually.
pub fn inspect_failure(
    error: &fe11::Error,
    mut report: impl FnMut(&fe11::ResourceRefusal),
) -> bool {
    let mut complete = true;
    for cause in error.resource_causes() {
        match cause {
            fe11::ResourceCause::Refusal(refusal) => report(refusal),
            fe11::ResourceCause::Truncated => complete = false,
        }
    }
    complete
}
