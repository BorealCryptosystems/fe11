// SPDX-License-Identifier: Apache-2.0
//! Capability-free diagnostics for local resource ownership.
//!
//! A row describes one contribution, not a native object. IDs are meaningful
//! only within this library instance. See the resource guide for pagination,
//! visibility across generations and the distinction between quota and loans.
use std::{
    fmt,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

mod credit;
mod delivery;
pub(crate) use delivery::{deliver, delivers, Delivered};
mod index;
use crate::atomic_update::AtomicUpdate;
pub(crate) use credit::Charge;
mod causes;
mod page;
pub(crate) mod reasons;
pub(crate) mod scope;
pub use causes::*;
pub(crate) use index::{Deferred, Index, Lease, Links};
pub use page::*;
pub(crate) use scope::{enter, Origin};

/// Name of a single local incarnation. Neither a handle nor a cleanup capability.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OwnerId(NonZeroU64);
impl fmt::Debug for OwnerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerId(..)")
    }
}
static NEXT: AtomicU64 = AtomicU64::new(1);
impl OwnerId {
    pub(crate) fn new() -> Option<Self> {
        let id = NEXT
            .update_checked(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        NonZeroU64::new(id).map(Self)
    }
    fn raw(id: Option<Self>) -> u64 {
        id.map_or(0, |v| v.0.get())
    }
    fn read(n: u64) -> Option<Self> {
        NonZeroU64::new(n).map(Self)
    }
}
pub(crate) mod sealed {
    pub trait Sealed {}
}
/// Compare a retained resource with an owner reported by the runtime.
pub trait ResourceIdentity: sealed::Sealed {
    /// Absence can mean no charge or an unavailable identity. It never proves termination.
    fn resource_owner_id(&self) -> Option<OwnerId>;
}

/// Local accounting domains, in the order used by the diagnostic counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum OwnerCategory {
    /// Session reservations, including retained records.
    Session,
    /// Session operations and continuations.
    Operation,
    /// Buffer credits.
    Memory,
    /// Object references and access permits.
    Reference,
    /// Lifecycle, callback and external participation.
    Runtime,
}
impl OwnerCategory {
    const ALL: [Self; 5] = [
        Self::Session,
        Self::Operation,
        Self::Memory,
        Self::Reference,
        Self::Runtime,
    ];
}
/// Present disposition of a local contribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OwnerState {
    /// Ordinary use.
    Occupied,
    /// Reservation preceding publication.
    Reserved,
    /// Native invocation outstanding.
    NativeInFlight,
    /// Closure has been requested and deferred.
    DeferredClose,
    /// Close or recovery in progress.
    Closing,
    /// A previous invocation may still need its loans.
    TerminationUnproven,
    /// The application holds the result.
    CallerHeld,
    /// A charge that lives with its containing module.
    Resident,
    /// Registered external work.
    ForeignWork,
    /// No safe interpretation.
    Unknown,
}
impl OwnerState {
    const ALL: [Self; 10] = [
        Self::Occupied,
        Self::Reserved,
        Self::NativeInFlight,
        Self::DeferredClose,
        Self::Closing,
        Self::TerminationUnproven,
        Self::CallerHeld,
        Self::Resident,
        Self::ForeignWork,
        Self::Unknown,
    ];
}
/// The action is conditional on the original capability still being usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerAction {
    /// No safe local action is known.
    NoneKnown,
    /// Await another owner or a call already in progress.
    Wait,
    /// Use the original session's close API.
    CloseSession,
    /// Resume deferred cleanup through the original module view.
    ReapSessions,
    /// Consult the original recovery owner.
    Recover,
    /// Continue or finish with the original ticket.
    Advance,
    /// Release a returned value.
    DropOutput,
    /// Release the reference without destroying the native object.
    DropReference,
    /// The lifecycle owner or a registered participant must act.
    OwnerIntervention,
}
/// Kind of local refusal, independent of the native return code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalClass {
    /// Releasing other owners cannot satisfy this request.
    IntrinsicLimit,
    /// Several charges may contribute.
    AggregatePressure,
    /// A conflicting access is required.
    ExclusiveConflict,
    /// No reliable completion evidence.
    SettlementUnknown,
    /// A preparation became stale.
    StateChanged,
    /// No reliable owner could be observed.
    ObservationUnavailable,
}
/// Strength of the attribution recorded at the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRelation {
    /// A unique, visible holder was observed.
    ExactAtDecision,
    /// Inspect the limiting account, without blaming one holder.
    Contributors,
    /// An unseen participant contributed when the refusal was recorded.
    OtherClients,
    /// No identity can be inferred.
    Unknown,
}
/// Local scope involved in a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerScope {
    /// Entire shared account.
    Module,
    /// Read-write part of that account.
    ReadWrite,
    /// All contexts of one token.
    Token,
    /// Read-write sessions of one token.
    TokenReadWrite,
    /// One registry or other local account.
    Account,
    /// One session.
    Session,
    /// Identity and scope were not observed.
    Unknown,
}
/// Immutable evidence of a refusal. Debug omits all correlation data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResourceRefusal {
    class: RefusalClass,
    category: Option<OwnerCategory>,
    relation: OwnerRelation,
    scope: OwnerScope,
    pub(crate) audience: Option<OwnerId>,
    pub(crate) domain: Option<OwnerId>,
    key: Option<OwnerId>,
    direct: Option<OwnerId>,
    revision: Option<NonZeroU64>,
}
impl fmt::Debug for ResourceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceRefusal")
            .field("class", &self.class)
            .field("category", &self.category)
            .field("scope", &self.scope)
            .field("relation", &self.relation)
            .finish_non_exhaustive()
    }
}
impl ResourceRefusal {
    pub(crate) fn classify(&mut self, reason: crate::BusyReason) {
        self.class = reasons::busy_evidence(reason).class;
    }
    /// Construct a local error without a runtime observation.
    pub const fn unavailable() -> Self {
        Self {
            class: RefusalClass::ObservationUnavailable,
            category: None,
            relation: OwnerRelation::Unknown,
            scope: OwnerScope::Unknown,
            audience: None,
            domain: None,
            key: None,
            direct: None,
            revision: None,
        }
    }
    /// Decision class.
    pub fn class(&self) -> RefusalClass {
        self.class
    }
    /// Limiting category, if known.
    pub fn category(&self) -> Option<OwnerCategory> {
        self.category
    }
    /// Scope examined by the failing predicate.
    pub fn scope(&self) -> OwnerScope {
        self.scope
    }
    /// Origin of the attribution.
    pub fn relation(&self) -> OwnerRelation {
        self.relation
    }
    /// Historical direct owner, never an arbitrary contributor.
    pub fn owner(&self) -> Option<OwnerId> {
        self.direct
    }
    /// Whether the decision has an account revision.
    pub fn correlated(&self) -> bool {
        self.revision.is_some()
    }
    pub(crate) fn intrinsic(category: OwnerCategory) -> Self {
        Self {
            class: RefusalClass::IntrinsicLimit,
            category: Some(category),
            ..Self::unavailable()
        }
    }
}

/// Identity forwarding preserves the underlying credit across moves and aliases.
macro_rules! identify_by {
    ($ty:ty, optional $field:tt) => {
        impl $crate::owners::sealed::Sealed for $ty {}
        impl $crate::ResourceIdentity for $ty {
            fn resource_owner_id(&self) -> Option<$crate::OwnerId> {
                $crate::ResourceIdentity::resource_owner_id(self.$field.as_ref()?)
            }
        }
    };
    ($ty:ty,$field:tt) => {
        impl $crate::owners::sealed::Sealed for $ty {}
        impl $crate::ResourceIdentity for $ty {
            fn resource_owner_id(&self) -> Option<$crate::OwnerId> {
                $crate::ResourceIdentity::resource_owner_id(&self.$field)
            }
        }
    };
}
pub(crate) use identify_by;
