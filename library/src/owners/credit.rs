// SPDX-License-Identifier: Apache-2.0
//! Fixed-size, non-cloneable token embedded in each credit. The existing
//! budget Arc owns the slots. No allocation, registration of addresses or
//! identity lookup is needed during a footprint measurement.
use super::{index::Row, *};
use std::sync::{atomic::Ordering::SeqCst, Arc};

#[derive(Default)]
pub(crate) enum Charge {
    #[default]
    Empty,
    Indexed(usize),
    // Retain the opaque identity, even when no descriptor was available.
    Missing(Option<OwnerId>),
}

impl Charge {
    pub(crate) fn new(index: &Arc<Index>, bytes: usize) -> Self {
        if bytes == 0 {
            return Self::default();
        }
        Self::register(index, OwnerId::new(), false)
    }
    fn register(index: &Index, id: Option<OwnerId>, retry: bool) -> Self {
        let links = scope::current()
            .filter(|o| std::ptr::eq(index, o.index.as_ref()))
            .map(|o| o.links)
            .unwrap_or_else(|| Links {
                runtime: OwnerId::read(index.current.load(SeqCst)),
                ..Default::default()
            });
        let p = &index.parts[OwnerCategory::Memory as usize];
        let _transition = p.clock.writing();
        if let Some((id, pos)) = id.and_then(|id| p.claim(None).map(|pos| (id, pos))) {
            p.slots[pos].publish(Some(Row {
                id,
                links,
                account: index.domain,
                ticket: 0,
                units: 1,
                parent: links.operation,
                state: OwnerState::Occupied,
                charged: true,
                rw: false,
            }));
            if retry {
                p.missing.fetch_sub(1, SeqCst);
            }
            Self::Indexed(pos)
        } else {
            if !retry {
                p.missing.fetch_add(1, SeqCst);
            }
            Self::Missing(id)
        }
    }
    pub(crate) fn remove(&mut self, index: &Index) {
        if matches!(self, Self::Empty) {
            return;
        }
        let p = &index.parts[OwnerCategory::Memory as usize];
        let _transition = p.clock.writing();
        match std::mem::take(self) {
            Self::Indexed(pos) => p.release(pos),
            Self::Missing(_) => {
                p.missing.fetch_sub(1, SeqCst);
            }
            Self::Empty => {}
        }
    }
    pub(crate) fn id(&self, index: &Index) -> Option<OwnerId> {
        match *self {
            Self::Empty => None,
            Self::Missing(id) => id,
            Self::Indexed(pos) => index.parts[OwnerCategory::Memory as usize]
                .slots
                .get(pos)?
                .read()
                .ok()
                .flatten()
                .map(|r| r.id),
        }
    }
    // Only the operation publisher writes its unique cell and identity
    // credits. A retained alias may read the row but cannot relabel it.
    pub(crate) fn link_operation(&self, index: &Index, owner: &Lease) {
        let Self::Indexed(pos) = *self else { return };
        let Some(origin) = owner.origin() else { return };
        if !std::ptr::eq(index, origin.index.as_ref()) {
            return;
        }
        let part = &index.parts[OwnerCategory::Memory as usize];
        let slot = &part.slots[pos];
        if let Ok(Some(mut row)) = slot.read() {
            if row.links.operation == origin.links.operation {
                return;
            }
            let _change = part.clock.writing();
            row.links = origin.links;
            row.parent = origin.links.operation;
            slot.publish(Some(row));
        }
    }

    pub(crate) fn classify(&mut self, index: &Index, state: OwnerState) {
        // The final recipient is authoritative at handoff. Never infer the
        // original client of a missing credit from an unrelated later read.
        if let Self::Missing(id) = *self {
            if !crate::notify::in_callback() {
                *self = Self::register(index, id, true);
            }
        }
        let Self::Indexed(pos) = *self else { return };
        let part = &index.parts[OwnerCategory::Memory as usize];
        let slot = &part.slots[pos];
        if let Ok(Some(mut row)) = slot.read() {
            let previous = row.links.client;
            if state == OwnerState::Resident {
                row.links.client = row.links.runtime;
                row.links.context = None;
                row.links.session = None;
                row.links.operation = None;
                row.parent = None;
            } else if let Some(recipient) =
                scope::current().filter(|o| std::ptr::eq(index, o.index.as_ref()))
            {
                if row.links.client != recipient.links.client
                    || row.links.runtime != recipient.links.runtime
                {
                    row.links = recipient.links;
                    row.parent = None;
                }
            }
            if row.state == state && previous == row.links.client {
                return;
            }
            let _change = (previous != row.links.client).then(|| part.clock.writing());
            row.state = state;
            slot.publish(Some(row));
        }
    }
}
