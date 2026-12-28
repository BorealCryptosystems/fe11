// SPDX-License-Identifier: Apache-2.0
//! Stack-scoped producer attribution. A scope never authorizes a call. It
//! restores the previous audience on every exit, including unwinding. Do not
//! inherit an interrupted caller's identity on entry to an application callback.
use super::*;
use std::{cell::RefCell, marker::PhantomData, rc::Rc, sync::Arc};

#[derive(Clone)]
pub(crate) struct Origin {
    pub index: Arc<Index>,
    pub links: Links,
}
type Active = (usize, Origin);
thread_local! {static CURRENT:RefCell<Option<Active>>=const{RefCell::new(None)};}
pub(crate) struct Scope(Option<Active>, PhantomData<Rc<()>>);
pub(crate) fn enter(origin: Origin) -> Scope {
    Scope(
        CURRENT
            .try_with(|c| c.replace(Some((crate::notify::callback_depth(), origin))))
            .ok()
            .flatten(),
        PhantomData,
    )
}
impl Drop for Scope {
    fn drop(&mut self) {
        let _ = CURRENT.try_with(|c| c.replace(self.0.take()));
    }
}
pub(crate) fn current() -> Option<Origin> {
    let depth = crate::notify::callback_depth();
    CURRENT
        .try_with(|c| {
            c.borrow()
                .as_ref()
                .filter(|(entered, _)| *entered == depth)
                .map(|(_, origin)| origin.clone())
        })
        .ok()
        .flatten()
}

/// A producer gets storage from its own authority, never from a caller.
/// Missing attribution still reserves a row (or contributes to a gap).
/// A reentrant call establishes a fresh audience at its own callback depth.
pub(crate) fn links(index: &Arc<Index>) -> Links {
    current()
        .filter(|o| Arc::ptr_eq(index, &o.index))
        .map(|o| o.links)
        .unwrap_or_else(|| Links {
            runtime: OwnerId::read(index.current.load(Ordering::SeqCst)),
            ..Default::default()
        })
}

pub(crate) fn watch(
    index: &Arc<Index>,
    category: OwnerCategory,
    state: OwnerState,
    account: Option<OwnerId>,
    rw: bool,
) -> Option<Lease> {
    Some(index.watch(category, state, links(index), account, None, rw))
}
pub(crate) fn evidence(category: OwnerCategory, class: RefusalClass) -> ResourceRefusal {
    if class == RefusalClass::IntrinsicLimit {
        return ResourceRefusal::intrinsic(category);
    }
    let origin = current();
    let links = origin.as_ref().map(|o| o.links).unwrap_or_default();
    // A reason classifies a decision. Only the authority that actually
    // observed the holder or the limiting account may attach a filter.
    ResourceRefusal {
        category: Some(category),
        class,
        domain: origin.as_ref().and_then(|o| o.index.domain),
        audience: links.client,
        ..ResourceRefusal::unavailable()
    }
}
impl Origin {
    pub(crate) fn from_inner(
        inner: &crate::module::Inner,
        client: crate::module::ClientId,
        context: Option<OwnerId>,
        session: Option<OwnerId>,
    ) -> Self {
        let runtime = inner.owner_runtime;
        let links = Links {
            runtime,
            client: client.audience(runtime),
            context,
            session,
            operation: None,
        };
        Self {
            links,
            index: inner.symmetric_budget.index.clone(),
        }
    }
}
impl crate::Session {
    pub(crate) fn owner_origin(&self) -> Origin {
        Origin::from_inner(
            &self.inner,
            self.entry.credit.client_id(),
            self.snapshot.owner_context,
            self.entry.credit.owner_id(),
        )
    }
}
impl sealed::Sealed for crate::Session {}
impl ResourceIdentity for crate::Session {
    fn resource_owner_id(&self) -> Option<OwnerId> {
        self.entry.credit.owner_id()
    }
}
impl sealed::Sealed for crate::TokenContext {}
impl ResourceIdentity for crate::TokenContext {
    fn resource_owner_id(&self) -> Option<OwnerId> {
        self.snapshot.owner_context
    }
}
impl sealed::Sealed for crate::Module {}
impl ResourceIdentity for crate::Module {
    fn resource_owner_id(&self) -> Option<OwnerId> {
        self.owner_origin().links.client
    }
}

/// Sample the revision before reading the predicate. A concurrent transition
/// invalidates the correlation, not the refusal or its original reason.
pub(crate) struct Sample {
    category: OwnerCategory,
    origin: Option<Origin>,
    before: Option<NonZeroU64>,
}
impl Sample {
    pub(crate) fn begin(index: &Arc<Index>, category: OwnerCategory) -> Self {
        let origin = current().filter(|o| Arc::ptr_eq(index, &o.index));
        let before = origin
            .as_ref()
            .and_then(|o| o.index.parts[category as usize].clock.read());
        Self {
            origin,
            category,
            before,
        }
    }
    pub(crate) fn pressure(&self, scope: OwnerScope, key: Option<OwnerId>) -> ResourceRefusal {
        let mut r = evidence(self.category, RefusalClass::AggregatePressure);
        if self.origin.is_none() {
            return r;
        }
        r.key = key;
        r.scope = if matches!(
            scope,
            OwnerScope::Token | OwnerScope::TokenReadWrite | OwnerScope::Account
        ) && key.is_none()
        {
            OwnerScope::Unknown
        } else {
            scope
        };
        if let Some(origin) = &self.origin {
            let part = &origin.index.parts[self.category as usize];
            let revision = part.revision(scope, key);
            let now = part.clock.read();
            if r.domain == origin.index.domain
                && r.audience == origin.links.client
                && r.scope != OwnerScope::Unknown
            {
                if now.is_some() && now == self.before {
                    r.revision = revision;
                }
                r.relation = OwnerRelation::Contributors;
            } else {
                r.scope = OwnerScope::Unknown;
                r.key = None;
            }
        }
        r
    }
}

pub(crate) fn conflict(
    index: &Index,
    category: OwnerCategory,
    account: Option<OwnerId>,
) -> ResourceRefusal {
    let mut r = evidence(category, RefusalClass::ExclusiveConflict);
    if account.is_some() && r.domain.is_some() && r.domain == index.domain && r.audience.is_some() {
        r.scope = OwnerScope::Account;
        r.key = account;
        r.relation = OwnerRelation::Contributors;
    }
    r
}
