// SPDX-License-Identifier: Apache-2.0
//! Explicit input injection into an initialized digest; no implicit replay.
mod api;
use super::{DigestSelection, Step};
use crate::advanced::{
    poll, progress, AdvancedSession, AdvancedSessionMode, MessageRoute, NativeActivity,
    OperationBody, OperationPacing, OperationProgress, OperationTicket, ValidationCaptureMode,
};
use crate::native::frame::NativeFrame;
use crate::{
    bounds,
    error::check,
    module::State,
    symmetric::memory::{Buffer, ControlledReservation, Credit, UnboundBuffer},
    Error, Result, Session,
};
use fe11_sys::{CK_OBJECT_HANDLE, CK_ULONG};
use std::sync::{atomic::Ordering, Arc};

enum Input<'a> {
    Bytes(&'a [u8], crate::InputLimits),
    Key(&'a crate::NativeObjectRef),
}
impl Input<'_> {
    fn checked_bytes(&self, session: &Session) -> Result<usize> {
        match self {
            Self::Bytes(bytes, limits) => {
                limits.validate(session.inner.crypto_options.limits, &[bytes])?;
                bounds::ck_length(bytes.len())?;
                Ok(bytes.len())
            }
            Self::Key(_) => Ok(0),
        }
    }
}

enum OwnedInput {
    Bytes {
        input: Buffer,
        expected: Buffer,
        length: CK_ULONG,
    },
    Key {
        handle: CK_OBJECT_HANDLE,
        _permit: crate::registry::ReadPermit,
        _identity: Arc<crate::managed::NativeIdentity>,
    },
}
struct InputFrame {
    input: OwnedInput,
    _credit: Credit,
}
impl InputFrame {
    fn unchanged(&self) -> bool {
        match &self.input {
            OwnedInput::Bytes {
                input, expected, ..
            } => input.as_slice() == expected.as_slice(),
            OwnedInput::Key { .. } => true,
        }
    }
}

// Candidates have no native pointers. Byte copies are populated only after the
// entire aggregate has exact capacity credit; a key keeps caller-owned identity
// separate from its prepaid attribution slot and final native read permission.
enum PreparedInput {
    Bytes(InputFrame),
    Key {
        reader: crate::registry::PreparedReader,
        credit: Credit,
    },
}
impl PreparedInput {
    fn prepare(
        session: &Session,
        budget: &Arc<crate::symmetric::memory::Budget>,
        request: &Input<'_>,
        admission: &crate::ResourceAdmission,
        mut before: impl FnMut() -> Result<()>,
    ) -> Result<Self> {
        let size = request.checked_bytes(session)?;
        let metadata = std::mem::size_of::<InputFrame>()
            + crate::native::frame::SessionFrame::<'_, InputFrame>::allocation_bytes();
        let mut required = size
            .checked_mul(2)
            .and_then(|n| n.checked_add(metadata))
            .ok_or(Error::Rejected(crate::RejectionReason::DigestContinuation(
                crate::DigestContinuationRejection::DigestInjectionStorageSize,
            )))?;
        loop {
            let mut prepaid = match budget
                .reserve_controlled_retaining::<std::convert::Infallible>(
                    required,
                    crate::session::lifecycle_diagnostics::Store::allocation_bytes(),
                    admission,
                    || {
                        before()?;
                        Ok(None)
                    },
                    || Ok(None),
                )? {
                ControlledReservation::Acquired(credit) => credit,
                ControlledReservation::Redirect(never) => match never {},
            };
            match request {
                Input::Bytes(bytes, _) => {
                    let input = UnboundBuffer::allocate(size)?;
                    let expected = UnboundBuffer::allocate(size)?;
                    let actual = input
                        .allocated()
                        .checked_add(expected.allocated())
                        .and_then(|n| n.checked_add(metadata))
                        .ok_or(Error::Rejected(crate::RejectionReason::DigestContinuation(
                            crate::DigestContinuationRejection::DigestInjectionStorageSize,
                        )))?;
                    if actual > required {
                        drop(input);
                        drop(expected);
                        drop(prepaid);
                        required = actual;
                        continue;
                    }
                    prepaid.release(required - actual);
                    let mut input = input.bind(&mut prepaid)?;
                    let mut expected = expected.bind(&mut prepaid)?;
                    input.as_mut().copy_from_slice(bytes);
                    expected.as_mut().copy_from_slice(bytes);
                    return Ok(Self::Bytes(InputFrame {
                        input: OwnedInput::Bytes {
                            input,
                            expected,
                            length: bounds::ck_length(size)?,
                        },
                        _credit: prepaid,
                    }));
                }
                Input::Key(key) => {
                    let reader = key.identity.activity()?.prepare_reader_checked(
                        session.uid,
                        admission,
                        &mut before,
                    )?;
                    return Ok(Self::Key {
                        reader,
                        credit: prepaid,
                    });
                }
            }
        }
    }

    fn read_permit(&self, retained: &mut Option<crate::registry::ReadPermit>) -> Result<()> {
        match self {
            Self::Bytes(_) => Ok(()),
            Self::Key { reader, .. } => {
                reader.acquire_into(&crate::admission_wait::current(), retained)
            }
        }
    }

    fn wait_available(
        &self,
        admission: &crate::ResourceAdmission,
        before: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Bytes(_) => Ok(()),
            Self::Key { reader, .. } => reader.wait_available_checked(admission, before),
        }
    }

    fn bind_retained(
        prepared: &mut Option<Self>,
        session: &Session,
        access: &State,
        request: &Input<'_>,
        permit: &mut Option<crate::registry::ReadPermit>,
        retired_reader: &mut Option<crate::registry::PreparedReader>,
    ) -> Result<InputFrame> {
        // All checks borrow the caller's retained slots. No error can consume
        // an admitted permit or preparation while the caller owns access.
        let key = match (prepared.as_ref(), request, permit.as_ref()) {
            (Some(Self::Bytes(_)), Input::Bytes(..), None) => None,
            (Some(Self::Key { .. }), Input::Key(key), Some(_)) => {
                if retired_reader.is_some() {
                    return Err(Error::Rejected(crate::RejectionReason::DigestContinuation(
                        crate::DigestContinuationRejection::DigestReaderRetirementOccupied,
                    )));
                }
                Some((
                    session.native_object_handle(access, key)?,
                    key.identity.clone(),
                ))
            }
            _ => {
                return Err(Error::Rejected(crate::RejectionReason::DigestContinuation(
                    crate::DigestContinuationRejection::DigestInputPreparation,
                )))
            }
        };
        // Only infallible transfers remain. Keep attribution outside the
        // guards even after its permit has moved into the native input.
        Ok(
            match prepared.take().expect("validated digest preparation") {
                Self::Bytes(frame) => frame,
                Self::Key { reader, credit } => {
                    *retired_reader = Some(reader);
                    let (handle, identity) = key.expect("validated key input");
                    InputFrame {
                        input: OwnedInput::Key {
                            handle,
                            _permit: permit.take().expect("validated key permit"),
                            _identity: identity,
                        },
                        _credit: credit,
                    }
                }
            },
        )
    }
}

fn synchronous(session: &Session) -> Result<()> {
    if session.entry.mode != AdvancedSessionMode::Synchronous {
        return Err(Error::Rejected(crate::RejectionReason::DigestContinuation(
            crate::DigestContinuationRejection::CallerDrivenDigestRequiresASynchronousSession,
        )));
    }
    Ok(())
}

// Check the result shape before any native call or ticket consumption. This
// prevents a caller from accidentally discarding another digest API's result.
#[derive(Clone, Copy)]
enum ResultContract {
    Prehash,
    Native,
    Extension,
}
impl ResultContract {
    fn matches(self, selection: DigestSelection) -> bool {
        matches!(
            (self, selection),
            (Self::Prehash, DigestSelection::Typed(_))
                | (Self::Extension, DigestSelection::Extension { .. })
                | (
                    Self::Native,
                    DigestSelection::Native(_)
                        | DigestSelection::NativeSingle(_)
                        | DigestSelection::GostOid(_)
                )
        )
    }
}
fn finish(
    session: &Session,
    ticket: &mut OperationTicket,
    contract: ResultContract,
    retired_owner: &mut Option<Arc<crate::advanced::ledger::OperationCell>>,
) -> Result<OperationProgress> {
    synchronous(session)?;
    if !Arc::ptr_eq(&ticket.owner, &session.inner) || ticket.uid != session.uid || ticket.id == 0 {
        return Err(Error::Rejected(crate::RejectionReason::OperationOwnership(
            crate::OperationOwnershipRejection::ForeignOrConsumedDigestTicket,
        )));
    }
    let mut released = crate::advanced::poll::ReleasedInputs::default();
    let access = session.advanced_access()?;
    if session.entry.advanced_progress.retired(ticket.id)? {
        ticket.id = 0;
        return Err(Error::Rejected(crate::RejectionReason::OperationOwnership(
            crate::OperationOwnershipRejection::ForeignOrConsumedDigestTicket,
        )));
    }
    {
        let held = access.operations.get_ticket_with(
            session.uid,
            ticket.id,
            crate::RejectionReason::OperationOwnership(
                crate::OperationOwnershipRejection::StaleDigestTicket,
            ),
        )?;
        let mut operation = held.lock().map_err(|_| Error::Poisoned)?;
        if operation.id != ticket.id {
            return Err(Error::Rejected(crate::RejectionReason::OperationOwnership(
                crate::OperationOwnershipRejection::StaleDigestTicket,
            )));
        }
        operation.check_control_access(&session.entry)?;
        if operation.cancellation.is_withdrawn()
            || operation.cancel.is_submitted()
            || operation.state_io().is_some()
            || operation.transfer.as_ref().is_some()
            || operation.joined.is_some()
            || operation.continuation_status.is_frozen()
            || operation.validation_pending()
        {
            return Err(Error::Busy(crate::BusyReason::DigestContinuation(
                crate::DigestContinuationBusy::DigestControlInProgress,
            )));
        }
        match &mut operation.body {
            OperationBody::Digest(body)
                if contract.matches(body.frame.selection) && !body.validation_requested =>
            {
                body.input.close();
            }
            _ => {
                return Err(Error::Rejected(crate::RejectionReason::DigestContinuation(
                    crate::DigestContinuationRejection::DigestResultContractMismatch,
                )))
            }
        }
    }

    let result = poll::poll_with_access(
        session,
        ticket,
        &access,
        OperationPacing::Eager,
        &mut released,
    );
    *retired_owner = released.take_owner();
    result
}

mod injection;
use injection::inject;
