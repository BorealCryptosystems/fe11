// SPDX-License-Identifier: Apache-2.0
//! Ownership evidence is inspectable but does not change the original outcome.
use fe11::*;

fn denied() -> Error {
    Error::Busy(
        BusyReason::SessionAccounting(SessionAccountingBusy::SessionCapacity),
        ResourceRefusal::unavailable(),
    )
}

#[test]
fn observations_are_orthogonal_to_reason_and_equality() {
    let denied = denied();
    assert_eq!(
        denied.resource_diagnostic_state(),
        DiagnosticState::Unavailable
    );
    assert_eq!(
        denied.busy_reason(),
        Some(BusyReason::SessionAccounting(
            SessionAccountingBusy::SessionCapacity
        ))
    );
    let unavailable = ResourceRefusal::unavailable();
    assert_eq!(
        Error::AdmissionDeadline(None),
        Error::AdmissionDeadline(Some(unavailable))
    );
    assert_eq!(
        Error::Poisoned.resource_diagnostic_state(),
        DiagnosticState::Poisoned
    );
    assert!(!format!("{denied:?}").contains("audience"));
    assert_eq!(denied.resource_refusal(), Some(&unavailable));
}

#[test]
fn cleanup_keeps_both_branches_and_reports_truncation() {
    let mut operation = denied();
    for _ in 0..16 {
        operation = Error::ObjectsMayRemain(Box::new(operation));
    }
    let failure = Error::CleanupFailed {
        operation: Box::new(operation),
        cleanup: Box::new(denied()),
    };
    let mut seen = failure.resource_causes();
    assert!(matches!(seen.next(), Some(ResourceCause::Truncated)));
    assert!(matches!(seen.next(), Some(ResourceCause::Refusal(_))));
    assert!(seen.next().is_none());
    assert!(failure.resource_refusal().is_none());
}

#[path = "../native/configuration.rs"]
pub(super) mod configuration;

/// Requires an isolated, already initialized token. This test does not log in
/// or create any token objects. The digest comes from the operator's manifest.
#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn admission_and_visibility() -> fe11::Result<()> {
    use configuration::*;
    use std::time::{Duration, Instant};
    let config = native_fixture();
    let mut limits = Budgets::ordinary();
    limits.sessions = 1;
    let (owner, client) = config.builder(&limits).open_shared()?;
    let module = owner.module();
    let other = owner.client()?;
    let token = select_token(module, &config.label).expect("unique test token");
    let ctx = client.select(&token)?;
    let session = ctx.open_session(false)?;
    let session_id = session.resource_owner_id().unwrap();
    assert_eq!(format!("{session_id:?}"), "OwnerId(..)");
    let err = ctx.open_session(false).err().expect("full session account");
    assert_eq!(
        err.rejection_reason(),
        Some(RejectionReason::SessionAccounting(
            SessionAccountingRejection::SessionLimit
        ))
    );
    let evidence = err.resource_refusal().unwrap();
    assert_eq!(evidence.class(), RefusalClass::AggregatePressure);
    let query = OwnerQuery::for_refusal(evidence);
    let mut output = [None; 1];
    let first = client.resource_owners(query, &mut output).unwrap();
    assert_eq!(first.freshness, Freshness::SameRevision);
    let inventory = client
        .resource_owners(OwnerQuery::all(), &mut [None])
        .unwrap();
    assert!(inventory.accounting.capacity.iter().all(|&n| n > 0));
    assert_eq!(first.accounting.capacity, inventory.accounting.capacity);
    assert_eq!(first.accounting.bytes, inventory.accounting.bytes);
    assert_eq!(first.accounting.missing[1..], [0; 4]);
    assert_eq!(first.count, 1);
    let row = output[0].unwrap();
    assert_eq!(row.id(), session_id);
    assert_eq!(row.session(), Some(session_id));
    assert_eq!(row.context(), ctx.resource_owner_id());
    assert_eq!(row.client(), client.resource_owner_id());
    assert_eq!(row.actions(), OwnerAction::CloseSession);
    let continuation = first.next().unwrap();
    assert!(matches!(
        other.resource_owners(continuation, &mut output),
        Err(OwnerQueryError::AudienceMismatch)
    ));
    assert!(matches!(
        client.resource_owners(query, &mut []),
        Err(OwnerQueryError::BufferRequired)
    ));
    let anonymous = other
        .resource_owners(OwnerQuery::all(), &mut output)
        .unwrap();
    assert!(anonymous.other.present(OwnerCategory::Session));
    assert_eq!(anonymous.count, 0);
    let detail = module
        .resource_owners(OwnerQuery::all(), &mut output)
        .unwrap();
    assert_eq!(detail.count, 1);
    assert_eq!(output[0].unwrap().id(), session_id);
    // Save the other client's partial view while the session is still held.
    let peer = other.select(&token)?;
    let blocked = peer
        .open_session(false)
        .err()
        .expect("session held elsewhere");
    let refusal = OwnerQuery::for_refusal(blocked.resource_refusal().unwrap());
    let initial = other.resource_owners(refusal, &mut output).unwrap();
    assert_eq!(initial.count, 0);
    assert!(initial.other.present(OwnerCategory::Session));
    let history = anonymous.next().expect("multi-category inventory");
    let deadline = with_resource_admission(
        ResourceAdmission::WaitUntil {
            deadline: Instant::now() + Duration::from_millis(100),
            cancellation: AdmissionCancellation::new(),
        },
        || ctx.open_session(false),
    )
    .err()
    .unwrap();
    assert!(matches!(deadline, Error::AdmissionDeadline(Some(_))));
    let cancelled = AdmissionCancellation::new();
    cancelled.cancel();
    let stopped = with_resource_admission(
        ResourceAdmission::WaitUntil {
            deadline: Instant::now() + Duration::from_secs(3600),
            cancellation: cancelled,
        },
        || ctx.open_session(false),
    )
    .err()
    .unwrap();
    assert!(matches!(stopped, Error::AdmissionCancelled(None)));
    session.close()?;
    let past = other.resource_owners(history, &mut output).unwrap();
    assert!(past.other.present(OwnerCategory::Session));
    assert_eq!(past.count, 0);
    assert_eq!(past.freshness, Freshness::CurrentObservation);
    assert!(matches!(past.coverage, Coverage::Partial(_)));
    let stale = other.resource_owners(refusal, &mut output).unwrap();
    assert_eq!(stale.freshness, Freshness::ChangedSinceRefusal);
    let mut fresh = OwnerQuery::all();
    loop {
        let now = other.resource_owners(fresh, &mut output).unwrap();
        assert_eq!(now.freshness, Freshness::CurrentObservation);
        assert!(!now.other.present(OwnerCategory::Session));
        let Some(next) = now.next() else { break };
        fresh = next;
    }
    drop(peer);
    let after = client.resource_owners(continuation, &mut output).unwrap();
    assert_eq!(after.freshness, Freshness::ChangedSinceRefusal);
    assert!(matches!(after.coverage, Coverage::Partial(_)));
    let replacement = ctx.open_session(false)?;
    assert_ne!(replacement.resource_owner_id(), Some(session_id));
    replacement.close()?;
    module.close()?;
    drop((replacement, session, ctx, client, other, owner));
    let no_slots = config
        .builder(&limits)
        .owner_diagnostic_capacity(0)
        .open()?;
    let c = no_slots.select(&token)?;
    let s = c.open_session(false)?;
    let empty = no_slots
        .resource_owners(OwnerQuery::all(), &mut output)
        .unwrap();
    assert!(matches!(empty.coverage,Coverage::Partial(g) if g.contains(ObservationGap::Capacity)));
    let refusal = c.open_session(false).err().expect("full session account");
    let filtered = no_slots
        .resource_owners(
            OwnerQuery::for_refusal(refusal.resource_refusal().unwrap()),
            &mut output,
        )
        .unwrap();
    assert_eq!(empty.accounting.capacity, [0; 5]);
    assert_eq!(filtered.accounting.capacity, empty.accounting.capacity);
    assert_eq!(filtered.accounting.bytes, empty.accounting.bytes);
    assert_eq!(filtered.accounting.missing[1..], [0; 4]);
    s.close()?;
    no_slots.close()?;
    drop((s, c, no_slots));
    config.open(&limits)?.close()
}

pub(super) fn native_fixture() -> configuration::Configuration {
    use configuration::*;
    let hex = std::env::var("FE11_OWNER_MODULE_SHA256").expect("expected digest");
    assert!(hex.is_ascii() && hex.len() == 64);
    let config = Configuration {
        module: std::env::var_os("FE11_OWNER_MODULE")
            .expect("module path")
            .into(),
        module_sha256: std::array::from_fn(|i| {
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
        }),
        label: std::env::var("FE11_OWNER_LABEL").expect("isolated token label"),
        interface: InterfaceSelection::ProviderDefault,
    };
    config
}

fn observed(module: &Module, id: OwnerId) -> Option<ResourceOwner> {
    let mut query = OwnerQuery::all();
    let mut buf = [None; 16];
    loop {
        let page = module.resource_owners(query, &mut buf).unwrap();
        assert!(page.examined <= 64);
        if let Some(row) = buf[..page.count]
            .iter()
            .flatten()
            .find(|row| row.id() == id)
        {
            return Some(*row);
        }
        if let Some(next) = page.next() {
            query = next
        } else {
            assert!(
                matches!(page.coverage, Coverage::Complete),
                "{:?}",
                page.coverage
            );
            return None;
        }
    }
}

#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn retained_owners() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let limits = Budgets::ordinary();
    let module = config.open(&limits)?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let ctx = module.select(&token)?;
    let session = ctx.open_session(false)?;
    let output = session.generate_random(32)?;
    let output_id = output.resource_owner_id().unwrap();
    let row = observed(&module, output_id).unwrap();
    assert_eq!(row.category(), OwnerCategory::Memory);
    assert_eq!(row.actions(), OwnerAction::DropOutput);
    assert_eq!(row.session(), session.resource_owner_id());
    let mut ticket = session.begin_digest(HashAlgorithm::Sha256)?;
    let op = ticket.resource_owner_id().unwrap();
    assert_eq!(observed(&module, op).unwrap().operation(), Some(op));
    let mut query = OwnerQuery::all();
    let mut rows = [None; 32];
    let mut linked = false;
    loop {
        let page = module.resource_owners(query, &mut rows).unwrap();
        linked |= rows[..page.count].iter().flatten().any(|row| {
            row.category() == OwnerCategory::Memory
                && row.parent() == Some(op)
                && row.operation() == Some(op)
        });
        match page.next() {
            Some(next) => query = next,
            None => break,
        }
    }
    assert!(linked, "an installed operation owns its credited identity");
    session.digest_update(&mut ticket, b"public input", None)?;
    assert_eq!(ticket.resource_owner_id(), Some(op));
    let _digest = session.finish_digest(&mut ticket)?;
    assert!(observed(&module, op).is_none());
    let mut native = session.begin_native_digest(NativeDigestAlgorithm::Sha256)?;
    session.digest_update(&mut native, b"public input", None)?;
    let value = session.finish_native_digest(&mut native)?;
    let value_id = value.resource_owner_id().expect("digest credit");
    assert_eq!(
        observed(&module, value_id).unwrap().actions(),
        OwnerAction::DropOutput
    );
    drop(value);
    assert!(observed(&module, value_id).is_none());
    let mut search = session.iter_native_objects(&[], None)?;
    let cursor = search.resource_owner_id().unwrap();
    assert_eq!(
        observed(&module, cursor).unwrap().category(),
        OwnerCategory::Operation
    );
    search.finish()?;
    drop(search);
    assert!(observed(&module, cursor).is_none());
    let orphan = session.begin_digest(HashAlgorithm::Sha256)?;
    let retained = orphan.resource_owner_id().unwrap();
    drop(orphan);
    assert!(observed(&module, retained).is_some());
    session.close()?;
    assert!(observed(&module, retained).is_none());
    assert!(observed(&module, output_id).is_some());
    drop(output);
    assert!(observed(&module, output_id).is_none());
    module.close()
}

/// A full index must not block admission. Once the first reservation closes,
/// the next ledger visit must recover the second identity without renaming it.
#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn capacity_recovery() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let mut limits = Budgets::ordinary();
    limits.sessions = 2;
    let module = config
        .builder(&limits)
        .owner_diagnostic_capacity(1)
        .open()?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let context = module.select(&token)?;
    let first = context.open_session(false)?;
    let second = context.open_session(false)?;
    let id = second.resource_owner_id().expect("ledger identity");
    let mut rows = [None; 4];
    let full = module
        .resource_owners(OwnerQuery::all(), &mut rows)
        .unwrap();
    assert_eq!(full.accounting.capacity[0], 1);
    assert_eq!(full.accounting.missing[0], 1);
    assert!(
        matches!(full.coverage,Coverage::Partial(gap) if gap.contains(ObservationGap::Capacity))
    );
    assert_eq!(full.count, 1);
    assert_eq!(Some(rows[0].unwrap().id()), first.resource_owner_id());
    first.close()?;
    module.resource_status()?;
    let recovered = module
        .resource_owners(OwnerQuery::all(), &mut rows)
        .unwrap();
    assert_eq!(recovered.accounting.missing[0], 0);
    assert_eq!(recovered.count, 1);
    assert_eq!(rows[0].unwrap().id(), id);
    second.close()?;
    module.close()
}

/// The resident index must reduce the same allowance as held outputs. Derive
/// the difference from the observed allocation, not a target-specific layout.
#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn shared_memory_ceiling() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let mut limits = Budgets::ordinary();
    limits.buffer_bytes = 1024 * 1024;
    let mut measurements = Vec::new();
    for capacity in [0, 512] {
        let module = config
            .builder(&limits)
            .owner_diagnostic_capacity(capacity)
            .open()?;
        let token = select_token(&module, &config.label).expect("unique test token");
        let context = module.select(&token)?;
        let session = context.open_session(false)?;
        let mut rows = [None; 8];
        let index = module
            .resource_owners(OwnerQuery::all(), &mut rows)
            .unwrap()
            .accounting;
        assert_eq!(index.capacity.iter().sum::<usize>(), capacity);
        match session.generate_random(limits.buffer_bytes) {
            Err(Error::ResourceLimitExceeded {
                resource: ResourceKind::SymmetricByteBudget,
                requested,
                limit,
                refusal,
            }) => {
                assert_eq!(limit, limits.buffer_bytes);
                assert_eq!(refusal.class(), RefusalClass::IntrinsicLimit);
                measurements.push((index.bytes, requested));
            }
            _ => panic!("resident storage must count toward the intrinsic bound"),
        }
        if capacity != 0 {
            let bytes = limits.buffer_bytes * 3 / 5;
            let output = session.generate_random(bytes)?;
            let id = output.resource_owner_id().expect("held credit");
            let failure = session
                .generate_random(bytes)
                .err()
                .expect("temporary pressure");
            let refusal = failure.resource_refusal().unwrap();
            assert_eq!(refusal.class(), RefusalClass::AggregatePressure);
            let mut query = OwnerQuery::for_refusal(refusal);
            let mut owners = 0;
            loop {
                let page = module.resource_owners(query, &mut rows).unwrap();
                owners += rows[..page.count]
                    .iter()
                    .flatten()
                    .filter(|r| r.id() == id)
                    .count();
                if let Some(next) = page.next() {
                    query = next
                } else {
                    assert!(matches!(page.coverage, Coverage::Complete));
                    break;
                }
            }
            assert_eq!(owners, 1);
            drop(output);
            let freed = module
                .resource_owners(OwnerQuery::for_refusal(refusal), &mut rows)
                .unwrap();
            assert_eq!(freed.freshness, Freshness::ChangedSinceRefusal);
            drop(session.generate_random(bytes)?);
        }
        session.close()?;
        module.close()?;
    }
    let [(small, before), (large, after)] = measurements[..] else {
        unreachable!()
    };
    assert!(large > small);
    assert_eq!(after - before, large - small);
    Ok(())
}

/// Only the pressure on the session account dates this observation. Repeated
/// byte-credit transfers must not prevent stable enumeration of that account.
#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn concurrent_observation() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let mut limits = Budgets::ordinary();
    limits.sessions = 1;
    let module = config.open(&limits)?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let context = module.select(&token)?;
    let session = context.open_session(false)?;
    let refusal = context.open_session(false).err().expect("session limit");
    let query = OwnerQuery::for_refusal(refusal.resource_refusal().unwrap());
    let expected = session.resource_owner_id().unwrap();
    let session = std::thread::scope(|threads| -> fe11::Result<_> {
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        let worker = threads.spawn(move || -> fe11::Result<_> {
            let first = session.generate_random(32)?;
            tx.send(first).expect("reader");
            for _ in 0..32 {
                drop(session.generate_random(32)?);
            }
            Ok(session)
        });
        let handoff = rx.recv().expect("output");
        let mut rows = [None; 1];
        for _ in 0..32 {
            let page = module.resource_owners(query, &mut rows).unwrap();
            assert_eq!(page.freshness, Freshness::SameRevision);
            assert_eq!(page.count, 1);
            assert_eq!(rows[0].unwrap().id(), expected);
        }
        drop(handoff);
        worker.join().expect("worker")
    })?;
    session.close()?;
    module.close()
}

#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn rotating_accounts() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let mut limits = Budgets::ordinary();
    limits.sessions = 3;
    let module = config
        .builder(&limits)
        .session_policy(SessionPolicy {
            module_read_write: 3,
            default_token: SessionLimit {
                total: 2,
                read_write: 1,
            },
            tokens: Vec::new(),
            announced_limits: AnnouncedSessionLimits::Ignore,
        })
        .open()?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let context = module.select(&token)?;
    let mut rows = [None; 8];
    let capacity = module
        .resource_owners(OwnerQuery::all(), &mut rows)
        .unwrap()
        .accounting
        .capacity[0];
    for _ in 0..(capacity * 3) {
        let session = context.open_session(true)?;
        let err = context
            .open_session(true)
            .err()
            .expect("token writer limit");
        let refusal = err.resource_refusal().unwrap();
        assert_eq!(refusal.scope(), OwnerScope::TokenReadWrite);
        let only_rw = OwnerQuery::for_refusal(refusal);
        let other = context.open_session(false)?;
        let page = module.resource_owners(only_rw, &mut rows).unwrap();
        assert_eq!(page.freshness, Freshness::SameRevision);
        assert_eq!(page.coverage, Coverage::Complete);
        assert_eq!(page.count, 1);
        assert_eq!(Some(rows[0].unwrap().id()), session.resource_owner_id());
        let full = context.open_session(false).err().expect("token limit");
        let refusal = full.resource_refusal().unwrap();
        assert_eq!(refusal.scope(), OwnerScope::Token);
        let page = module
            .resource_owners(OwnerQuery::for_refusal(refusal), &mut rows)
            .unwrap();
        assert_eq!(page.freshness, Freshness::SameRevision);
        assert_eq!(page.count, 2);
        other.close()?;
        session.close()?;
    }
    module.close()
}

#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn deferred_session() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let module = config.open(&Budgets::ordinary())?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let context = module.select(&token)?;
    let session = context.open_session(false)?;
    let id = session.resource_owner_id().unwrap();
    let drain = module.begin_drain()?;
    let refused = context
        .open_session(false)
        .err()
        .expect("drain in progress");
    let static_reason = refused.resource_refusal().expect("local decision");
    assert_eq!(static_reason.relation(), OwnerRelation::Unknown);
    assert_eq!(
        refused.resource_diagnostic_state(),
        DiagnosticState::Unavailable
    );
    let page = module
        .resource_owners(OwnerQuery::for_refusal(static_reason), &mut [None; 8])
        .unwrap();
    assert_eq!(page.count, 0);
    assert!(
        matches!(page.coverage,Coverage::Partial(g) if g.contains(ObservationGap::Unavailable))
    );
    drop(session);
    let held = observed(&module, id).expect("drop cannot finalize during a drain");
    assert_eq!(held.actions(), OwnerAction::ReapSessions);
    assert_eq!(held.state(), OwnerState::DeferredClose);
    assert_eq!(drain.reap_sessions(1)?, 1);
    assert!(observed(&module, id).is_none());
    drop(drain);
    module.close()
}

#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn reference_aliases() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let module = config
        .builder(&Budgets::ordinary())
        .object_limits(ObjectLimits {
            object_references: None,
            managed_references: Some(1),
            destination_reservations: None,
        })
        .open()?;
    let token = select_token(&module, &config.label).expect("unique test token");
    let session = module.select(&token)?.open_session(true)?;
    let fields = [
        AttributeInput {
            attribute: StandardAttribute::CLASS.into(),
            value: AttributeInputValue::Unsigned(fe11_sys::CKO_DATA as u64),
        },
        AttributeInput {
            attribute: StandardAttribute::TOKEN.into(),
            value: AttributeInputValue::Boolean(false),
        },
        AttributeInput {
            attribute: StandardAttribute::PRIVATE.into(),
            value: AttributeInputValue::Boolean(false),
        },
        AttributeInput {
            attribute: StandardAttribute::VALUE.into(),
            value: AttributeInputValue::Bytes(b"public data"),
        },
    ];
    let object = session.create_native_object(&fields, None)?;
    let alias = object.clone();
    let id = object.resource_owner_id().unwrap();
    assert_eq!(alias.resource_owner_id(), Some(id));
    drop(object);
    let error = session
        .create_native_object(&fields, None)
        .err()
        .expect("one live reference");
    let query = OwnerQuery::for_refusal(error.resource_refusal().unwrap());
    let mut rows = [None; 32];
    let page = module.resource_owners(query, &mut rows).unwrap();
    assert_eq!(page.count, 1);
    let row = rows[0].unwrap();
    assert_eq!(row.id(), id);
    assert_eq!(row.accounting(), 1);
    session.destroy_native_object(&alias)?;
    drop(alias);
    assert!(observed(&module, id).is_none());
    session.close()?;
    module.close()
}

#[test]
#[ignore = "requires an explicitly selected native module and test token"]
fn successor_visibility() -> fe11::Result<()> {
    use configuration::*;
    let config = native_fixture();
    let limits = Budgets::ordinary();
    let (old_owner, old_client) = config.builder(&limits).open_shared()?;
    let token = select_token(&old_client, &config.label).expect("unique test token");
    let session = old_client.select(&token)?.open_session(false)?;
    let held = session.generate_random(32)?;
    let id = held.resource_owner_id().unwrap();
    let mut rows = [None; 4];
    let page = old_client
        .resource_owners(OwnerQuery::all(), &mut rows)
        .unwrap();
    assert!(!observed(&old_client, id).unwrap().retired());
    session.close()?;
    old_owner.module().close()?;
    let (owner, client) = old_owner.successor(config.builder(&limits))?;
    let old_row = observed(owner.module(), id).expect("prior retained output");
    assert!(old_row.retired());
    assert_eq!(old_row.actions(), OwnerAction::DropOutput);
    assert_eq!(old_row.client(), old_client.resource_owner_id());
    assert!(observed(&client, id).is_none());
    let mut query = OwnerQuery::all();
    loop {
        let answer = client.resource_owners(query, &mut rows).unwrap();
        if let Some(next) = answer.next() {
            query = next;
        } else {
            assert!(answer.other.present(OwnerCategory::Memory));
            break;
        }
    }
    assert!(matches!(
        client.resource_owners(page.next().unwrap(), &mut rows),
        Err(OwnerQueryError::AudienceMismatch)
    ));
    let token = select_token(&client, &config.label).expect("unique test token");
    let next = client.select(&token)?.open_session(false)?;
    let current = next.resource_owner_id().unwrap();
    assert!(observed(&old_client, current).is_none());
    assert!(observed(old_owner.module(), current).is_none());
    assert!(observed(owner.module(), current).is_some());
    drop(held);
    assert!(observed(owner.module(), id).is_none());
    next.close()?;
    owner.module().close()
}
