// SPDX-License-Identifier: Apache-2.0
//! Bounded, role-filtered enumeration. Never lock an operation to read it.
use super::{
    index::{Links, Row},
    *,
};
use std::sync::atomic::Ordering::SeqCst;

/// Reason why absence cannot be inferred from the rows returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationGap {
    /// The configured diagnostic partition is full.
    Capacity,
    /// Concurrent transition.
    Transition,
    /// No storage or no observation.
    Unavailable,
    /// Coordination failed.
    Poisoned,
    /// No further unique counter values.
    CounterExhausted,
    /// The originating view was not observable.
    MissingOrigin,
    /// Reserved for a future domain-expiry observation. Expired cursors currently return an error.
    DomainExpired,
}
/// Cumulative reasons for incomplete enumeration.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationGaps(u16);
impl ObservationGaps {
    fn add(&mut self, g: ObservationGap) {
        self.0 |= 1 << (g as usize);
    }
    /// Whether this reason occurred during the traversal.
    pub fn contains(self, g: ObservationGap) -> bool {
        self.0 & (1 << (g as usize)) != 0
    }
}
/// Coverage of a traversal up through this page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Stable membership through the last page. States are sampled separately.
    Complete,
    /// More slots need examination.
    More,
    /// Missing evidence, possibly with additional pages.
    Partial(ObservationGaps),
}
/// Relationship to a previous decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// No refusal supplied.
    CurrentObservation,
    /// Same contribution revision as the decision.
    SameRevision,
    /// Compare current rows only, without reconstructing the past.
    ChangedSinceRefusal,
    /// A comparison could not be made.
    Uncorrelated,
}
/// No page was produced. Discard any previous contents of the supplied buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerQueryError {
    /// At least one output slot is required.
    BufferRequired,
    /// The request belongs to a different ownership chain.
    ForeignRuntime,
    /// A cursor cannot be transferred between participants or generations.
    AudienceMismatch,
    /// The traversal can no longer be resumed.
    CursorExpired,
}
/// One local resource contribution. Never includes a native handle or object attributes.
#[derive(Clone, Copy)]
pub struct ResourceOwner {
    row: Row,
    category: OwnerCategory,
    retired: bool,
    redacted: bool,
}
/// Exposure of the related owner information in this view.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum OriginVisibility {
    /// Known links belong to a visible participant.
    Visible,
    /// Links to other participants have been removed.
    Redacted,
    /// Information could not be observed.
    Unknown,
}
impl fmt::Debug for ResourceOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceOwner")
            .field("category", &self.category)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}
impl ResourceOwner {
    /// Opaque owner identity.
    pub fn id(&self) -> OwnerId {
        self.row.id
    }
    /// Generation of the owning runtime.
    pub fn runtime(&self) -> Option<OwnerId> {
        self.row.links.runtime
    }
    /// Originating client, when known.
    pub fn client(&self) -> Option<OwnerId> {
        self.row.links.client
    }
    /// Token context incarnation.
    pub fn context(&self) -> Option<OwnerId> {
        self.row.links.context
    }
    /// Session incarnation.
    pub fn session(&self) -> Option<OwnerId> {
        self.row.links.session
    }
    /// Operation incarnation.
    pub fn operation(&self) -> Option<OwnerId> {
        self.row.links.operation
    }
    /// Related visible owner.
    pub fn parent(&self) -> Option<OwnerId> {
        self.row.parent
    }
    /// Accounting category.
    pub fn category(&self) -> OwnerCategory {
        self.category
    }
    /// Observed disposition.
    pub fn state(&self) -> OwnerState {
        self.row.state
    }
    /// Whether this is a contribution from a previous generation.
    pub fn retired(&self) -> bool {
        self.retired
    }
    /// Whether quota remains reserved independently of native retention.
    pub fn counts_against_quota(&self) -> bool {
        self.row.charged
    }
    /// Number of local reservations, never payload or buffer lengths.
    pub fn accounting(&self) -> usize {
        if self.row.charged {
            self.row.units
        } else {
            0
        }
    }
    /// Fact preventing immediate release.
    pub fn cause(&self) -> OwnerState {
        self.row.state
    }
    /// Link quality is explicit when this view cannot see the whole chain.
    pub fn origin(&self) -> OriginVisibility {
        if self.row.links.client.is_none() {
            OriginVisibility::Unknown
        } else if self.redacted {
            OriginVisibility::Redacted
        } else {
            OriginVisibility::Visible
        }
    }
    /// Conditional next action, subject to all checks on the original capability.
    pub fn actions(&self) -> OwnerAction {
        use OwnerAction::*;
        // A caller-held allocation can still be released after retirement.
        if self.row.state == OwnerState::CallerHeld {
            return DropOutput;
        }
        if self.retired {
            return OwnerIntervention;
        }
        match self.row.state {
            OwnerState::DeferredClose => ReapSessions,
            OwnerState::TerminationUnproven if self.category == OwnerCategory::Operation => {
                OwnerIntervention
            }
            OwnerState::TerminationUnproven => Recover,
            OwnerState::ForeignWork => OwnerIntervention,
            OwnerState::Resident | OwnerState::Unknown => NoneKnown,
            OwnerState::Occupied => match self.category {
                OwnerCategory::Session => CloseSession,
                OwnerCategory::Operation => Advance,
                OwnerCategory::Reference => DropReference,
                _ => Wait,
            },
            _ => Wait,
        }
    }
}
/// Cumulative anonymous indicators. No per-client cardinality is exposed.
#[derive(Default, Clone, Copy, Debug)]
pub struct OtherOwners(u8);
impl OtherOwners {
    /// Another view contributed at refusal or during this traversal.
    ///
    /// This indication is cumulative, even when the current page examined
    /// no slots. Releasing the resource does not clear an earlier observation.
    /// Check the page freshness and start a new inventory for a current view.
    pub fn present(&self, c: OwnerCategory) -> bool {
        self.0 & (1 << c as usize) != 0
    }
}
/// Memory and completeness of the auxiliary diagnostic storage.
#[derive(Default, Clone, Copy, Debug)]
pub struct OwnerAccounting {
    /// Preallocated table payload including free lists.
    pub bytes: usize,
    /// Global slot capacities, including zero-sized partitions, independent
    /// of filtering. Order: session, operation, memory, reference, runtime.
    pub capacity: [usize; 5],
    /// Missing rows for the selected categories, in capacity order.
    /// Unselected entries are zero, not evidence of full coverage.
    /// Clients see only a presence bit for each selected category.
    pub missing: [usize; 5],
}
#[derive(Clone, Copy)]
struct Cursor {
    domain: Option<OwnerId>,
    audience: Option<OwnerId>,
    part: usize,
    pos: usize,
    stamps: [Option<NonZeroU64>; 5],
    gaps: ObservationGaps,
    other: OtherOwners,
}
/// A new enumeration or an opaque continuation of a previous page.
#[derive(Clone, Copy)]
pub struct OwnerQuery {
    refusal: Option<ResourceRefusal>,
    cursor: Option<Cursor>,
}
impl OwnerQuery {
    /// Enumerate all visible local owners.
    pub fn all() -> Self {
        Self {
            refusal: None,
            cursor: None,
        }
    }
    /// Restrict enumeration to the contributors to one denial.
    pub fn for_refusal(r: &ResourceRefusal) -> Self {
        Self {
            refusal: Some(*r),
            cursor: None,
        }
    }
}
/// Receipt for the initialized prefix of a caller-owned slice.
pub struct OwnerPage {
    /// Number of valid rows from the beginning of the slice.
    pub count: usize,
    /// Number of physical positions examined by this call.
    pub examined: usize,
    /// Completeness through this page.
    pub coverage: Coverage,
    /// Relationship to the originating decision.
    pub freshness: Freshness,
    /// Anonymous participation by other clients.
    pub other: OtherOwners,
    /// Fixed storage and current coverage limits.
    pub accounting: OwnerAccounting,
    next: Option<OwnerQuery>,
}
impl OwnerPage {
    /// Resume even if the current page had no visible rows.
    pub fn next(&self) -> Option<OwnerQuery> {
        self.next
    }
}
impl ResourceRefusal {
    // A filtered cursor follows its own predicate. Activity on an unrelated
    // account must not invalidate a stable token or read-write selection.
    fn stamp(&self, part: &index::Partition) -> Option<NonZeroU64> {
        if self.direct.is_some() {
            part.clock.read()
        } else {
            part.revision(self.scope, self.key)
        }
    }
    fn includes(&self, row: Row) -> bool {
        if self.class == RefusalClass::IntrinsicLimit {
            return false;
        }
        if let Some(id) = self.direct {
            return row.id == id;
        }
        match self.scope {
            OwnerScope::Module => row.charged,
            OwnerScope::ReadWrite => row.charged && row.rw,
            OwnerScope::Token | OwnerScope::Account => row.charged && row.account == self.key,
            OwnerScope::TokenReadWrite => row.charged && row.rw && row.account == self.key,
            OwnerScope::Session => row.links.session == self.key,
            OwnerScope::Unknown => false,
        }
    }
}
impl crate::Module {
    /// Read bounded local ownership information without a native call.
    /// Only the first `count` elements belong to this page. Always inspect
    /// coverage and follow next even for an empty prefix.
    pub fn resource_owners(
        &self,
        query: OwnerQuery,
        rows: &mut [Option<ResourceOwner>],
    ) -> std::result::Result<OwnerPage, OwnerQueryError> {
        let view = self.owner_origin();
        self.inner
            .symmetric_budget
            .index
            .page(query, rows, view.links)
    }
}
impl Index {
    fn page(
        &self,
        query: OwnerQuery,
        rows: &mut [Option<ResourceOwner>],
        view: Links,
    ) -> std::result::Result<OwnerPage, OwnerQueryError> {
        use OwnerQueryError::*;
        let filter = query.refusal;
        let selected = filter.and_then(|r| r.category);
        let audience = view.client.ok_or(CursorExpired)?;
        let owner = view.runtime == Some(audience);
        let mut cursor = query.cursor.unwrap_or_else(|| Cursor {
            domain: self.domain,
            audience: view.client,
            part: selected.map_or(0, |c| c as usize),
            pos: 0,
            stamps: std::array::from_fn(|i| match filter {
                Some(r) if r.category == Some(OwnerCategory::ALL[i]) => r.stamp(&self.parts[i]),
                Some(_) => None,
                None => self.parts[i].clock.read(),
            }),
            gaps: ObservationGaps::default(),
            other: OtherOwners::default(),
        });
        if self.domain.is_none() {
            return Err(CursorExpired);
        }
        if cursor.domain != self.domain
            || filter.is_some_and(|r| r.domain.is_some() && r.domain != self.domain)
        {
            return Err(ForeignRuntime);
        }
        if cursor.audience != view.client
            || filter.is_some_and(|r| r.audience.is_some() && r.audience != view.client)
        {
            return Err(AudienceMismatch);
        }
        if rows.is_empty() {
            return Err(BufferRequired);
        }
        let mut accounting = OwnerAccounting {
            bytes: self.bytes,
            capacity: std::array::from_fn(|i| self.parts[i].slots.len()),
            missing: [0; 5]
        };
        let mut gaps = cursor.gaps;
        if self.unavailable {
            gaps.add(ObservationGap::Unavailable)
        }
        let unknown = filter.is_some_and(|r| {
            r.domain.is_none() || r.audience.is_none() || r.scope == OwnerScope::Unknown
        });
        if unknown {
            gaps.add(ObservationGap::Unavailable)
        }
        if let Some(r) = filter.filter(|r| r.relation == OwnerRelation::OtherClients) {
            // A positive observation at refusal, never a cross-client ID.
            if let Some(c) = r.category {
                cursor.other.0 |= 1 << c as usize;
            }
        }
        let mut count = 0;
        let mut examined = 0;
        let end = if unknown {
            0
        } else {
            selected.map_or(5, |c| c as usize + 1)
        };
        let bound = 64.min(rows.len().saturating_mul(4));
        while cursor.part < end && examined < bound && count < rows.len() {
            let i = cursor.part;
            let Some(slot) = self.parts[i].slots.get(cursor.pos) else {
                cursor.part += 1;
                cursor.pos = 0;
                continue;
            };
            cursor.pos += 1;
            examined += 1;
            let row = match slot.read() {
                Ok(Some(row)) => row,
                Ok(None) => continue,
                Err(g) => {
                    gaps.add(g);
                    continue;
                }
            };
            if filter.is_some_and(|r| !r.includes(row)) {
                continue;
            }
            if row.links.client.is_none() {
                gaps.add(ObservationGap::MissingOrigin)
            }
            let visible = if owner {
                row.links.runtime.is_some()
                    && OwnerId::raw(row.links.runtime) <= OwnerId::raw(view.runtime)
            } else {
                row.links.client == view.client && row.links.runtime == view.runtime
            };
            if !visible {
                cursor.other.0 |= 1 << i;
                continue;
            }
            let mut row = row;
            let redacted = !owner && row.parent.is_some() && row.parent != row.links.operation;
            if redacted {
                row.parent = None;
            }
            rows[count] = Some(ResourceOwner {
                row,
                redacted,
                category: OwnerCategory::ALL[i],
                retired: OwnerId::raw(row.links.runtime) != self.current.load(SeqCst),
            });
            count += 1;
        }
        let mut freshness = if filter.is_some() {
            Freshness::Uncorrelated
        } else {
            Freshness::CurrentObservation
        };
        for (i, part) in self.parts.iter().enumerate() {
            if selected.is_some_and(|c| c as usize != i) {
                continue;
            }
            let missing = part.missing.load(SeqCst);
            accounting.missing[i] = if owner {
                missing
            } else {
                usize::from(missing != 0)
            };
            if missing != 0 || part.slots.is_empty() {
                gaps.add(ObservationGap::Capacity)
            }
            if part.poisoned.load(SeqCst) {
                gaps.add(ObservationGap::Poisoned)
            }
            let stamp = filter.map_or_else(|| part.clock.read(), |r| r.stamp(part));
            if stamp.is_none()
                && filter.is_some_and(|r| {
                    r.direct.is_none() && r.key.is_some_and(|k| part.account(k).is_none())
                })
            {
                gaps.add(ObservationGap::Unavailable);
            } else if stamp.is_none() || stamp != cursor.stamps[i] {
                gaps.add(ObservationGap::Transition)
            }
            if let Some(old) = filter.and_then(|r| r.revision) {
                let revision =
                    stamp.filter(|&v| v != old || !gaps.contains(ObservationGap::Transition));
                freshness = match revision {
                    Some(v) if v == old => Freshness::SameRevision,
                    Some(_) => Freshness::ChangedSinceRefusal,
                    None => Freshness::Uncorrelated,
                };
            }
        }
        if NEXT.load(SeqCst) == u64::MAX {
            gaps.add(ObservationGap::CounterExhausted);
        }
        cursor.gaps = gaps;
        let next = (cursor.part < end).then_some(OwnerQuery {
            refusal: filter,
            cursor: Some(cursor),
        });
        let coverage = if gaps.0 != 0 {
            Coverage::Partial(gaps)
        } else if next.is_some() {
            Coverage::More
        } else {
            Coverage::Complete
        };
        Ok(OwnerPage {
            count,
            examined,
            coverage,
            freshness,
            accounting,
            other: cursor.other,
            next,
        })
    }
}
