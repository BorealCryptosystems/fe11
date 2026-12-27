// SPDX-License-Identifier: Apache-2.0
//! Aggregate publication storage for one completed native search.
use super::*;

pub(super) struct AllMatches {
    pub(super) identities: Vec<Arc<NativeIdentity>>,
    pub(super) permit: crate::registry::Reservation<NativeIdentity>,
    pub(super) published: usize,
    // Always empty while resident: an Inner Arc here would create a cycle.
    objects: Vec<NativeObjectRef>,
    credit: Credit,
}
impl AllMatches {
    pub(super) fn prepare(
        session: &Session,
        epoch: Option<u64>,
        count: usize,
        waiter: &Waiting<'_>,
        mut reserve: impl FnMut(usize) -> Result<(crate::registry::Reservation<NativeIdentity>, Credit)>,
    ) -> Result<Self> {
        let identity_bytes = count
            .checked_mul(NativeIdentity::allocation_bytes())
            .ok_or(Error::rejected(crate::RejectionReason::ObjectSearch(
                crate::ObjectSearchRejection::SearchIdentityStorageAccounting,
            )))?;
        let width = std::mem::size_of::<Arc<NativeIdentity>>()
            .checked_add(std::mem::size_of::<NativeObjectRef>())
            .ok_or(Error::rejected(crate::RejectionReason::ObjectSearch(
                crate::ObjectSearchRejection::SearchResultStorageAccounting,
            )))?;
        let mut required = count
            .checked_mul(width)
            .and_then(|n| n.checked_add(identity_bytes))
            .ok_or(Error::rejected(crate::RejectionReason::ObjectSearch(
                crate::ObjectSearchRejection::SearchResultStorageAccounting,
            )))?;
        'prepare: loop {
            waiter.check()?;
            let (mut permit, mut credit) = reserve(required)?;
            waiter.check()?;
            let mut identities = Vec::<Arc<NativeIdentity>>::new();
            let mut objects = Vec::<NativeObjectRef>::new();
            identities.try_reserve_exact(count).map_err(|_| {
                Error::rejected(crate::RejectionReason::ObjectSearch(
                    crate::ObjectSearchRejection::SearchIdentityAllocation,
                ))
            })?;
            objects.try_reserve_exact(count).map_err(|_| {
                Error::rejected(crate::RejectionReason::ObjectSearch(
                    crate::ObjectSearchRejection::SearchResultAllocation,
                ))
            })?;
            let actual = identities
                .capacity()
                .checked_mul(std::mem::size_of::<Arc<NativeIdentity>>())
                .and_then(|n| {
                    objects
                        .capacity()
                        .checked_mul(std::mem::size_of::<NativeObjectRef>())
                        .and_then(|m| n.checked_add(m))
                })
                .and_then(|n| n.checked_add(identity_bytes))
                .ok_or(Error::rejected(crate::RejectionReason::ObjectSearch(
                    crate::ObjectSearchRejection::SearchResultStorageAccounting,
                )))?;
            if actual > required {
                // Never wait while retaining a rejected private allocation/quota.
                drop((identities, objects, credit, permit));
                required = actual;
                continue;
            }
            credit.release(required - actual);
            // Full observations stay pinned. A native stream publishes only
            // unobserved handles, so its bookkeeping stamp may follow the
            // current context without promoting any private attribute report.
            let stamp = epoch.unwrap_or_else(|| session.snapshot.authentication_stamp());
            for _ in 0..count {
                match NativeIdentity::prepare_discovery(session, stamp, &mut permit, &mut credit) {
                    Ok(identity) => identities.push(identity),
                    Err(Error::Rejected(
                        crate::RejectionReason::Authentication(
                            crate::AuthenticationRejection::AuthenticationEpochChanged,
                        ),
                        _,
                    )) if epoch.is_none() => {
                        // The native batch remains resident: retry only local
                        // preparation, never Find. Release every partial credit
                        // and reference before another admission can wait.
                        drop((identities, objects, credit, permit));
                        continue 'prepare;
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(Self {
                identities,
                permit,
                published: 0,
                objects,
                credit,
            });
        }
    }

    pub(super) fn result(mut self, session: &Session, count: usize) -> Result<NativeObjectMatches> {
        if self.published != count
            || self.identities.len() != count
            || self.objects.capacity() < count
        {
            return Err(Error::rejected(crate::RejectionReason::ObjectSearch(
                crate::ObjectSearchRejection::SearchPublicationIncomplete,
            )));
        }
        // The resident owner has been consumed. Moving identities into already
        // allocated output storage introduces neither allocation nor native work.
        for identity in self.identities.drain(..) {
            self.objects.push(NativeObjectRef {
                inner: session.inner.clone(),
                identity,
                output_slot: None,
            });
        }
        let identity_storage = self
            .identities
            .capacity()
            .checked_mul(std::mem::size_of::<Arc<NativeIdentity>>())
            .ok_or(Error::rejected(crate::RejectionReason::ObjectSearch(
                crate::ObjectSearchRejection::SearchResultStorageAccounting,
            )))?;
        drop(self.identities);
        self.credit.release(identity_storage);
        Ok(NativeObjectMatches {
            objects: self.objects,
            _credit: self.credit,
        })
    }
}
