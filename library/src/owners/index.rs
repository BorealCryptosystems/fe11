// SPDX-License-Identifier: Apache-2.0
//! The projection never owns a session, an operation, a reference or a credit.
//! A slot has one publisher. Readers only copy atomic words between equal,
//! even stamps. They never contend for the free list or follow native pointers.
use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    Arc, Mutex,
};

#[derive(Default)]
pub(super) struct Clock {
    writers: AtomicUsize,
    revision: AtomicU64,
}
impl Clock {
    pub(super) fn read(&self) -> Option<NonZeroU64> {
        let revision = self.revision.load(SeqCst);
        if self.writers.load(SeqCst) != 0 || self.revision.load(SeqCst) != revision {
            return None;
        }
        revision.checked_add(1).and_then(NonZeroU64::new)
    }
    pub(super) fn writing(&self) -> Change<'_> {
        self.writers.fetch_add(1, SeqCst);
        Change(self)
    }
}
pub(crate) struct Change<'a>(&'a Clock);
impl Drop for Change<'_> {
    fn drop(&mut self) {
        let _ = self
            .0
            .revision
            .update_checked(SeqCst, SeqCst, |n| n.checked_add(1));
        self.0.writers.fetch_sub(1, SeqCst);
    }
}

#[derive(Default)]
pub(super) struct Slot {
    // Concurrent application notifications borrow the registration. Their
    // atomic activity never competes with the exclusive slot publisher.
    callbacks: AtomicUsize,
    activity: Clock,
    stamp: AtomicU64,
    id: AtomicU64,
    runtime: AtomicU64,
    client: AtomicU64,
    context: AtomicU64,
    session: AtomicU64,
    operation: AtomicU64,
    account: AtomicU64,
    ticket: AtomicU64,
    units: AtomicUsize,
    parent: AtomicU64,
    flags: AtomicU64,
    released: AtomicBool,
    // The physical row and the account clock can occupy different slots.
    // Pins last through the row's withdrawal, even in a callback.
    pinned: AtomicUsize,
    pins: AtomicUsize,
    key: AtomicU64,
    total: Clock,
    writers: Clock,
}
#[derive(Clone, Copy, Default)]
pub(crate) struct Links {
    pub runtime: Option<OwnerId>,
    pub client: Option<OwnerId>,
    pub context: Option<OwnerId>,
    pub session: Option<OwnerId>,
    pub operation: Option<OwnerId>,
}
#[derive(Clone, Copy)]
pub(super) struct Row {
    pub id: OwnerId,
    pub links: Links,
    pub account: Option<OwnerId>,
    pub ticket: u64,
    pub units: usize,
    pub parent: Option<OwnerId>,
    pub state: OwnerState,
    pub charged: bool,
    pub rw: bool,
}
impl Row {
    fn clock_key(self, category: OwnerCategory) -> Option<OwnerId> {
        if category == OwnerCategory::Operation {
            self.links.session
        } else {
            self.account
        }
    }
}
impl Slot {
    pub(super) fn publish(&self, row: Option<Row>) {
        let Some(next) = self.stamp.load(SeqCst).checked_add(2) else {
            self.stamp.store(u64::MAX, SeqCst);
            return;
        };
        self.stamp.store(next - 1, SeqCst);
        self.id.store(OwnerId::raw(row.map(|v| v.id)), SeqCst);
        if let Some(r) = row {
            self.runtime.store(OwnerId::raw(r.links.runtime), SeqCst);
            self.client.store(OwnerId::raw(r.links.client), SeqCst);
            self.context.store(OwnerId::raw(r.links.context), SeqCst);
            self.session.store(OwnerId::raw(r.links.session), SeqCst);
            self.operation
                .store(OwnerId::raw(r.links.operation), SeqCst);
            self.account.store(OwnerId::raw(r.account), SeqCst);
            self.ticket.store(r.ticket, SeqCst);
            self.units.store(r.units, SeqCst);
            self.parent.store(OwnerId::raw(r.parent), SeqCst);
            self.flags.store(
                r.state as u64 | ((r.charged as u64) << 8) | ((r.rw as u64) << 9),
                SeqCst,
            );
        }
        self.stamp.store(next, SeqCst);
    }
    pub(super) fn read(&self) -> Result<Option<Row>, ObservationGap> {
        let start = self.stamp.load(SeqCst);
        if start == u64::MAX {
            return Err(ObservationGap::CounterExhausted);
        }
        if start % 2 != 0 {
            return Err(ObservationGap::Transition);
        }
        let id = OwnerId::read(self.id.load(SeqCst));
        let links = Links {
            runtime: OwnerId::read(self.runtime.load(SeqCst)),
            client: OwnerId::read(self.client.load(SeqCst)),
            context: OwnerId::read(self.context.load(SeqCst)),
            session: OwnerId::read(self.session.load(SeqCst)),
            operation: OwnerId::read(self.operation.load(SeqCst)),
        };
        let account = OwnerId::read(self.account.load(SeqCst));
        let parent = OwnerId::read(self.parent.load(SeqCst));
        let ticket = self.ticket.load(SeqCst);
        let units = self.units.load(SeqCst);
        let sequence = self.activity.read().ok_or(ObservationGap::Transition)?;
        let active = self.callbacks.load(SeqCst) != 0;
        let flags = self.flags.load(SeqCst);
        if self.activity.read() != Some(sequence) {
            return Err(ObservationGap::Transition);
        }
        if self.stamp.load(SeqCst) != start {
            return Err(ObservationGap::Transition);
        }
        Ok(id.map(|id| Row {
            id,
            links,
            account,
            ticket,
            units,
            parent,
            state: if active {
                OwnerState::NativeInFlight
            } else {
                OwnerState::ALL
                    .get((flags & 255) as usize)
                    .copied()
                    .unwrap_or(OwnerState::Unknown)
            },
            charged: flags & 256 != 0,
            rw: flags & 512 != 0,
        }))
    }
}
#[derive(Default)]
struct Free {
    positions: Vec<usize>,
    cursor: usize,
}
#[derive(Default)]
pub(super) struct Partition {
    pub slots: Vec<Slot>,
    free: Mutex<Free>,
    pub clock: Clock,
    pub missing: AtomicUsize,
    pub poisoned: AtomicBool,
    rw: Clock,
}
impl Partition {
    // Bounded open addressing. Only claimants holding the free-list lock
    // can assign keys. Readers, releases and callbacks never take it here.
    fn candidates(&self, key: OwnerId) -> impl Iterator<Item = usize> {
        let len = self.slots.len();
        (0..len.min(4)).map(move |i| (key.0.get() as usize % len + i) % len)
    }
    pub(super) fn account(&self, key: OwnerId) -> Option<usize> {
        self.candidates(key)
            .find(|&i| self.slots[i].key.load(SeqCst) == key.0.get())
    }
    fn pin(&self, pos: usize, key: Option<OwnerId>, free: &mut Free) -> Option<usize> {
        if let Some(key) = key {
            let found = self.account(key).or_else(|| {
                self.candidates(key)
                    .find(|&i| self.slots[i].pins.load(SeqCst) == 0)
            });
            // A keyed row must keep its clock for its whole visible lifetime.
            // Otherwise a later binding could miss a concurrent publication.
            // Return the reserved position and let the lease report the gap.
            let Some(i) = found else {
                free.positions.push(pos);
                return None;
            };
            let slot = &self.slots[i];
            if slot.key.load(SeqCst) != key.0.get() {
                let _a = slot.total.writing();
                let _b = slot.writers.writing();
                slot.key.store(key.0.get(), SeqCst);
            }
            slot.pins.fetch_add(1, SeqCst);
            self.slots[pos].pinned.store(i + 1, SeqCst);
        }
        Some(pos)
    }
    pub(super) fn revision(&self, scope: OwnerScope, key: Option<OwnerId>) -> Option<NonZeroU64> {
        match scope {
            OwnerScope::Module => return self.clock.read(),
            OwnerScope::ReadWrite => return self.rw.read(),
            OwnerScope::Unknown => return None,
            _ => {}
        }
        let key = key?;
        let i = self.account(key)?;
        let slot = &self.slots[i];
        let clock = if scope == OwnerScope::TokenReadWrite {
            &slot.writers
        } else {
            &slot.total
        };
        let revision = clock.read()?.get();
        // A returning account can occupy another physical clock. Include
        // its position in the stamp and never reset the clock on rebinding.
        if slot.key.load(SeqCst) != key.0.get() {
            return None;
        }
        NonZeroU64::new(
            revision
                .checked_mul(self.slots.len() as u64)?
                .checked_add(i as u64)?,
        )
    }
    fn contribution(&self, cat: OwnerCategory, row: Option<Row>) -> [Option<Change<'_>>; 3] {
        let Some(row) = row else {
            return [None, None, None];
        };
        let account = if cat == OwnerCategory::Operation {
            row.links.session
        } else {
            row.account
        };
        let rw = cat == OwnerCategory::Session && row.rw;
        [
            rw.then(|| self.rw.writing()),
            account
                .and_then(|id| self.account(id).map(|i| &self.slots[i].total))
                .map(Clock::writing),
            account
                .filter(|_| rw)
                .and_then(|id| self.account(id).map(|i| &self.slots[i].writers))
                .map(Clock::writing),
        ]
    }
    fn prepare(&mut self, n: usize) -> Option<usize> {
        let free = self.free.get_mut().ok()?;
        free.positions.try_reserve_exact(n).ok()?;
        self.slots.try_reserve_exact(n).ok()?;
        self.slots.resize_with(n, Slot::default);
        free.positions.extend((0..n).rev());
        free.positions
            .capacity()
            .checked_mul(std::mem::size_of::<usize>())?
            .checked_add(
                self.slots
                    .capacity()
                    .checked_mul(std::mem::size_of::<Slot>())?,
            )
    }
    pub(super) fn claim(&self, key: Option<OwnerId>) -> Option<usize> {
        if crate::notify::in_callback() {
            return None;
        }
        let Ok(mut free) = self.free.lock() else {
            self.poisoned.store(true, SeqCst);
            return None;
        };
        if free.positions.is_empty() {
            for _ in 0..self.slots.len().min(64) {
                let pos = free.cursor;
                free.cursor = (pos + 1) % self.slots.len();
                if self.slots[pos].released.swap(false, SeqCst) {
                    return self.pin(pos, key, &mut free);
                }
            }
        }
        let pos = free.positions.pop()?;
        self.pin(pos, key, &mut free)
    }
    pub(super) fn release(&self, pos: usize) {
        self.slots[pos].publish(None);
        if let Some(i) = self.slots[pos].pinned.swap(0, SeqCst).checked_sub(1) {
            self.slots[i].pins.fetch_sub(1, SeqCst);
        }
        // The last even version leaves no room for another publication.
        if self.slots[pos].stamp.load(SeqCst) >= u64::MAX - 1 {
            self.slots[pos].stamp.store(u64::MAX, SeqCst);
            return;
        }
        if crate::notify::in_callback() {
            self.slots[pos].released.store(true, SeqCst)
        } else if let Ok(mut free) = self.free.lock() {
            free.positions.push(pos)
        } else {
            self.poisoned.store(true, SeqCst)
        }
    }
}

/// Shared only by generations drawing on the same physical byte account.
pub(crate) struct Index {
    pub(crate) domain: Option<OwnerId>,
    pub(super) parts: [Partition; 5],
    pub(crate) bytes: usize,
    pub(super) unavailable: bool,
    pub(crate) current: AtomicU64,
}
impl Index {
    pub(crate) fn activate(&self, id: Option<OwnerId>) {
        self.current.store(OwnerId::raw(id), SeqCst);
    }
    pub(crate) fn new(sessions: usize, total: Option<usize>, ceiling: usize) -> Arc<Self> {
        let n = sessions.min(64);
        let mut sizes = [2 * n + 1, 9 * n + 1, 12 * n + 1, 2 * n + 64, 3 * n + 64];
        if let Some(slots) = total {
            let sum: usize = sizes.iter().sum();
            for size in &mut sizes {
                *size = ((slots as u128 * *size as u128) / sum as u128) as usize;
            }
            let extra = slots - sizes.iter().sum::<usize>();
            for size in sizes.iter_mut().take(extra) {
                *size += 1;
            }
        }
        let mut parts: [Partition; 5] = Default::default();
        // Use the actual capacities retained by both vectors. Reject an
        // impossible size before touching the requested pages. If optional
        // projection storage does not fit, the fixed header records the gap.
        let header = std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>();
        let mut bytes = header;
        let mut unavailable = false;
        for (p, n) in parts.iter_mut().zip(sizes) {
            let slot_bytes = std::mem::size_of::<Slot>() + std::mem::size_of::<usize>();
            let Some(total) = n
                .checked_mul(slot_bytes)
                .filter(|&requested| requested <= ceiling.saturating_sub(bytes))
                .and_then(|_| p.prepare(n))
                .and_then(|actual| bytes.checked_add(actual))
                .filter(|&actual| actual <= ceiling)
            else {
                parts = Default::default();
                bytes = header;
                unavailable = true;
                break;
            };
            bytes = total;
        }
        Arc::new(Self {
            parts,
            domain: OwnerId::new(),
            bytes,
            unavailable,
            current: AtomicU64::new(0),
        })
    }
    pub(crate) fn changing(&self, c: OwnerCategory) -> Change<'_> {
        self.parts[c as usize].clock.writing()
    }
    pub(crate) fn watch(
        self: &Arc<Self>,
        cat: OwnerCategory,
        state: OwnerState,
        links: Links,
        account: Option<OwnerId>,
        parent: Option<OwnerId>,
        rw: bool,
    ) -> Lease {
        self.register(cat, state, links, account, parent, rw, 0, 1)
    }

    pub(crate) fn reserve_references(
        self: &Arc<Self>,
        account: Option<OwnerId>,
        units: usize,
    ) -> Lease {
        self.register(
            OwnerCategory::Reference,
            OwnerState::Reserved,
            scope::links(self),
            account,
            None,
            false,
            0,
            units,
        )
    }

    pub(crate) fn operation(self: &Arc<Self>, ticket: u64) -> Lease {
        self.register(
            OwnerCategory::Operation,
            OwnerState::Occupied,
            scope::links(self),
            None,
            None,
            false,
            ticket,
            1,
        )
    }

    fn register(
        self: &Arc<Self>,
        cat: OwnerCategory,
        state: OwnerState,
        links: Links,
        account: Option<OwnerId>,
        parent: Option<OwnerId>,
        rw: bool,
        ticket: u64,
        units: usize,
    ) -> Lease {
        let part = &self.parts[cat as usize];
        let _change = part.clock.writing();
        let row = OwnerId::new().map(|id| {
            let mut links = links;
            if cat == OwnerCategory::Session {
                links.session = Some(id)
            }
            if cat == OwnerCategory::Operation {
                links.operation = Some(id)
            }
            Row {
                id,
                links,
                account,
                ticket,
                units,
                parent,
                state,
                rw,
                charged: true,
            }
        });
        let pos = row.and_then(|r| part.claim(r.clock_key(cat)));
        let _account = part.contribution(cat, row);
        if let Some(i) = pos {
            part.slots[i].publish(row)
        } else {
            part.missing.fetch_add(1, SeqCst);
        }
        Lease {
            index: self.clone(),
            cat,
            position: AtomicUsize::new(pos.map_or(0, |i| i + 1)),
            pending: if pos.is_none() {
                row.map(Pending::from)
            } else {
                None
            },
        }
    }
}

/// A reservation born while its partition is full keeps its identity in the
/// authority. No wait queue or allocation is needed. Operations alone can
/// change incarnation through shared access, under their operation mutex.
struct Pending {
    origin: Links,
    parent: Option<OwnerId>,
    id: AtomicU64,
    account: AtomicU64,
    ticket: AtomicU64,
    units: AtomicUsize,
    flags: AtomicUsize,
}
impl From<Row> for Pending {
    fn from(row: Row) -> Self {
        Self {
            origin: row.links,
            parent: row.parent,
            id: AtomicU64::new(row.id.0.get()),
            account: AtomicU64::new(OwnerId::raw(row.account)),
            ticket: AtomicU64::new(row.ticket),
            units: AtomicUsize::new(row.units),
            flags: AtomicUsize::new(Self::flags(row)),
        }
    }
}
impl Pending {
    fn flags(row: Row) -> usize {
        row.state as usize | ((row.charged as usize) << 8) | ((row.rw as usize) << 9)
    }
    fn row(&self, cat: OwnerCategory) -> Option<Row> {
        let flags = self.flags.load(SeqCst);
        let id = OwnerId::read(self.id.load(SeqCst))?;
        let mut links = self.origin;
        if cat == OwnerCategory::Operation {
            links.operation = Some(id)
        }
        Some(Row {
            id,
            links,
            account: OwnerId::read(self.account.load(SeqCst)),
            ticket: self.ticket.load(SeqCst),
            units: self.units.load(SeqCst),
            parent: self.parent,
            state: *OwnerState::ALL.get(flags & 255)?,
            charged: flags & 256 != 0,
            rw: flags & 512 != 0,
        })
    }
}

pub(crate) struct Lease {
    index: Arc<Index>,
    cat: OwnerCategory,
    position: AtomicUsize,
    pending: Option<Pending>,
}
impl Lease {
    fn part(&self) -> &Partition {
        &self.index.parts[self.cat as usize]
    }
    fn position(&self) -> Option<usize> {
        self.position.load(SeqCst).checked_sub(1)
    }
    fn row(&self) -> Option<Row> {
        match self.position() {
            Some(pos) => self.part().slots.get(pos)?.read().ok().flatten(),
            None => self.pending.as_ref()?.row(self.cat),
        }
    }
    pub(crate) fn origin(&self) -> Option<Origin> {
        Some(Origin {
            index: self.index.clone(),
            links: self.row()?.links,
        })
    }
    pub(crate) fn id(&self) -> Option<OwnerId> {
        self.row().map(|r| r.id)
    }

    /// Only an authoritative visit can repair the projection. Multiple shared
    /// visits to an immutable record may compete, so reserve publication once.
    /// No reader or callback acquires the free list.
    pub(crate) fn revisit(&self) {
        if self.position().is_some() || crate::notify::in_callback() {
            return;
        }
        let Some(row) = self.row() else { return };
        let part = self.part();
        if self
            .position
            .compare_exchange(0, usize::MAX, SeqCst, SeqCst)
            .is_err()
        {
            return;
        }
        if let Some(pos) = part.claim(row.clock_key(self.cat)) {
            let _change = part.clock.writing();
            let _account = part.contribution(self.cat, Some(row));
            part.slots[pos].publish(Some(row));
            self.position.store(pos + 1, SeqCst);
            part.missing.fetch_sub(1, SeqCst);
        } else {
            self.position.store(0, SeqCst)
        }
    }
    /// Writes to a lease are serialized by the ledger or operation guard.
    fn publish(&self, row: Row) {
        if let Some(pos) = self.position() {
            if let Some(slot) = self.part().slots.get(pos) {
                slot.publish(Some(row))
            }
        } else if let Some(pending) = &self.pending {
            pending.account.store(OwnerId::raw(row.account), SeqCst);
            pending.ticket.store(row.ticket, SeqCst);
            pending.units.store(row.units, SeqCst);
            pending.flags.store(Pending::flags(row), SeqCst);
            pending.id.store(row.id.0.get(), SeqCst);
            self.revisit();
        }
    }
    pub(crate) fn publish_reference(&mut self, remaining: usize) -> Lease {
        let part = self.part();
        let _transition = part.clock.writing();
        let mut row = self.row();
        let _account = part.contribution(self.cat, row);
        if let Some(holder) = &mut row {
            holder.units = remaining;
            holder.charged = remaining != 0;
            self.publish(*holder);
        }
        self.index.watch(
            self.cat,
            OwnerState::Occupied,
            row.map(|r| r.links).unwrap_or_default(),
            row.and_then(|r| r.account),
            None,
            false,
        )
    }
    pub(crate) fn set(&mut self, state: OwnerState, charged: bool) {
        let Some(mut row) = self.row() else { return };
        let part = self.part();
        let _change = (row.charged != charged).then(|| part.clock.writing());
        let _account = _change
            .as_ref()
            .map(|_| part.contribution(self.cat, Some(row)));
        row.state = state;
        row.charged = charged;
        self.publish(row);
    }
    pub(crate) fn operation_state(&self, state: OwnerState) {
        let Some(mut row) = self.row() else { return };
        if row.state != state || self.position().is_none() {
            row.state = state;
            self.publish(row);
        }
    }
    pub(crate) fn replace_operation(&self, ticket: u64) {
        let Some(mut row) = self.row() else { return };
        let part = self.part();
        let _change = part.clock.writing();
        let _account = part.contribution(self.cat, Some(row));
        let Some(id) = OwnerId::new() else {
            if let Some(pos) = self.position() {
                part.slots[pos].stamp.store(u64::MAX, SeqCst);
            } else if let Some(pending) = &self.pending {
                pending.id.store(0, SeqCst);
            }
            return;
        };
        row.links.operation = Some(id);
        row.id = id;
        row.ticket = ticket;
        self.publish(row);
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let part = self.part();
        let _change = part.clock.writing();
        let _account = part.contribution(self.cat, self.row());
        if let Some(pos) = self.position() {
            part.release(pos)
        } else {
            part.missing.fetch_sub(1, SeqCst);
        }
    }
}

impl Index {
    // This bounded lookup can miss a retiring or unpublished ticket. It never
    // falls back to another operation on the same session or to native access.
    pub(crate) fn operation_id(&self, runtime: Option<OwnerId>, ticket: u64) -> Option<OwnerId> {
        if ticket == 0 {
            return None;
        }
        let generation = runtime?;
        let part = &self.parts[OwnerCategory::Operation as usize];
        part.slots
            .iter()
            .filter_map(|s| s.read().ok().flatten())
            .find(|row| row.links.runtime == Some(generation) && row.ticket == ticket)
            .map(|row| row.id)
    }
}

impl Lease {
    /// Only an authority that holds the conflicting record can name it.
    pub(crate) fn conflict(&self) -> ResourceRefusal {
        let mut r = scope::evidence(self.cat, RefusalClass::ExclusiveConflict);
        r.scope = OwnerScope::Unknown;
        r.key = None;
        r.relation = OwnerRelation::Unknown;
        if r.domain != self.index.domain || r.audience.is_none() {
            return r;
        }
        // The operation may be locked by another thread. Only that thread
        // retries a missing publication when it releases its guard.
        if self.cat != OwnerCategory::Operation {
            self.revisit();
        }
        let Some(row) = self.row() else { return r };
        let Some(origin) = scope::current() else {
            return r;
        };
        if (origin.links.runtime == origin.links.client
            && row.links.runtime.is_some()
            && OwnerId::raw(row.links.runtime) <= OwnerId::raw(origin.links.runtime))
            || (origin.links.client == row.links.client
                && origin.links.runtime == row.links.runtime)
        {
            r.direct = Some(row.id);
            r.scope = OwnerScope::Account;
            r.relation = OwnerRelation::ExactAtDecision;
        } else {
            r.relation = OwnerRelation::OtherClients
        }
        r
    }
}

/// The borrowed registration stays alive until the last callback returns.
/// No free-list operation or source lock is reachable from this guard.
pub(crate) struct CallbackActivity<'a>(&'a Slot);
impl Lease {
    pub(crate) fn callback(&self) -> Option<CallbackActivity<'_>> {
        let part = self.part();
        let slot = part.slots.get(self.position()?)?;
        let _write = slot.activity.writing();
        slot.callbacks.fetch_add(1, SeqCst);
        Some(CallbackActivity(slot))
    }
}
impl Drop for CallbackActivity<'_> {
    fn drop(&mut self) {
        let _write = self.0.activity.writing();
        self.0.callbacks.fetch_sub(1, SeqCst);
    }
}

/// Session Drop may have to defer closure without being able to take
/// even a short ledger lock. Never claim complete coverage in the gap.
pub(crate) struct Deferred {
    index: Arc<Index>,
    pending: AtomicBool,
}
impl Deferred {
    pub(crate) fn new(index: &Arc<Index>) -> Self {
        Self {
            index: index.clone(),
            pending: AtomicBool::new(false),
        }
    }
    fn partition(&self) -> &Partition {
        &self.index.parts[OwnerCategory::Session as usize]
    }
    pub(crate) fn announce(&self) {
        let p = self.partition();
        let _change = p.clock.writing();
        p.missing.fetch_add(1, SeqCst);
        if self.pending.swap(true, SeqCst) {
            p.missing.fetch_sub(1, SeqCst);
        }
    }
    pub(crate) fn pending(&self) -> bool {
        self.pending.load(SeqCst)
    }
    pub(crate) fn settle(&self) {
        if self.pending.swap(false, SeqCst) {
            let p = self.partition();
            let _change = p.clock.writing();
            p.missing.fetch_sub(1, SeqCst);
        }
    }
}
impl Drop for Deferred {
    fn drop(&mut self) {
        self.settle();
    }
}
