// SPDX-License-Identifier: Apache-2.0
//! Classify local reasons only. Native returns are never reinterpreted here.
use super::*;
use crate::diagnostics::*;
use crate::Error;
impl Error {
    pub(crate) fn busy(reason: BusyReason) -> Self {
        Self::Busy(reason, busy_evidence(reason))
    }
    pub(crate) fn rejected(reason: RejectionReason) -> Self {
        Self::Rejected(reason, rejection_evidence(reason))
    }
}
pub(crate) fn busy_evidence(reason: BusyReason) -> ResourceRefusal {
    use OwnerCategory::*;
    use RefusalClass::*;
    let (category, class) = match reason {
        BusyReason::AeadMessages(AeadMessagesBusy::AeadControlChanged { .. })
        | BusyReason::CipherContinuation(CipherContinuationBusy::CipherControlChanged { .. })
        | BusyReason::Detachment(DetachmentBusy::RestorationRequiresItsTransferTicket { .. })
        | BusyReason::NativeMessages(NativeMessagesBusy::GenericMessageControlChanged { .. })
        | BusyReason::NativeMessages(
            NativeMessagesBusy::MessageDestinationRevocationCapacityChanged { .. },
        )
        | BusyReason::SignatureContinuation(
            SignatureContinuationBusy::SignatureRevocationCapacityChanged { .. },
        )
        | BusyReason::SignatureMessages(SignatureMessagesBusy::MessageSignatureControlChanged {
            ..
        }) => (Operation, StateChanged),
        BusyReason::AsynchronousExecution(AsynchronousExecutionBusy::OperationTransferActive {
            ..
        })
        | BusyReason::AsynchronousExecution(AsynchronousExecutionBusy::RejoinDestinationActive {
            ..
        })
        | BusyReason::Authentication(AuthenticationBusy::OperationControlInProgress { .. })
        | BusyReason::Cancellation(CancellationBusy::CancellationPending { .. })
        | BusyReason::Cancellation(CancellationBusy::OperationDetachmentControl { .. })
        | BusyReason::Cancellation(CancellationBusy::OperationRejoinControl { .. })
        | BusyReason::Cancellation(CancellationBusy::StateRestorationActive { .. })
        | BusyReason::CheckpointCapture(CheckpointCaptureBusy::StateCaptureActive { .. })
        | BusyReason::CipherContinuation(CipherContinuationBusy::CipherControlInProgress {
            ..
        })
        | BusyReason::CombinedOperations(CombinedOperationsBusy::RecoveryDestinationActive {
            ..
        })
        | BusyReason::DigestContinuation(DigestContinuationBusy::DigestControlInProgress {
            ..
        })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::AdvancedFinalizationActivity {
            ..
        })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::AdvancedOperation { .. })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::AdvancedRetirementActivity {
            ..
        })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::AsynchronousJoinControl {
            ..
        })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::LiveAdvancedTokenBinding {
            ..
        })
        | BusyReason::OperationOwnership(OperationOwnershipBusy::NativeOperationCallPending {
            ..
        })
        | BusyReason::OperationOwnership(
            OperationOwnershipBusy::OperationObservationInProgress { .. },
        )
        | BusyReason::OperationOwnership(OperationOwnershipBusy::OperationStateControl {
            ..
        })
        | BusyReason::OperationRecovery(OperationRecoveryBusy::RecoveryControlInProgress {
            ..
        })
        | BusyReason::OperationState(OperationStateBusy::StateCaptureTransfer { .. })
        | BusyReason::Restoration(RestorationBusy::DestinationOperationControlActive { .. })
        | BusyReason::Restoration(RestorationBusy::RestorationControlActive { .. })
        | BusyReason::Restoration(RestorationBusy::RestorationTransferActive { .. })
        | BusyReason::SignatureContinuation(
            SignatureContinuationBusy::SignatureControlInProgress { .. },
        ) => (Operation, ExclusiveConflict),
        BusyReason::Callbacks(CallbacksBusy::NotificationRegistryCapacity { .. }) => {
            (Runtime, AggregatePressure)
        }
        BusyReason::CipherContinuation(
            CipherContinuationBusy::AeadPlaintextAwaitsSuccessfulFinal { .. },
        )
        | BusyReason::OperationOwnership(
            OperationOwnershipBusy::AdvancedNativeCompletionUnproven { .. },
        ) => (Operation, SettlementUnknown),
        BusyReason::DerivedObjectCreation(DerivedObjectCreationBusy::KeaCreationPlanChanged {
            ..
        })
        | BusyReason::DerivedObjectCreation(
            DerivedObjectCreationBusy::Sp800CreationPlanChanged { .. },
        )
        | BusyReason::DerivedObjectCreation(
            DerivedObjectCreationBusy::DerivationCreationPlanChanged { .. },
        )
        | BusyReason::DerivedObjectCreation(
            DerivedObjectCreationBusy::KeyTransportCreationPlanChanged { .. },
        )
        | BusyReason::KeyAdmission(KeyAdmissionBusy::InitialCreationPlanChanged { .. })
        | BusyReason::ObjectCopy(ObjectCopyBusy::CopyCreationPlanChanged { .. })
        | BusyReason::ObjectCreation(ObjectCreationBusy::GenerationCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectCreation(ObjectCreationBusy::KeyMaterialCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectCreation(ObjectCreationBusy::NativeObjectCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectCreation(ObjectCreationBusy::PrivateImportCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectCreation(ObjectCreationBusy::PublicImportCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectCreation(ObjectCreationBusy::TypedObjectCreationPlanChanged {
            ..
        })
        | BusyReason::ObjectMutation(ObjectMutationBusy::ContentCreationPlanChanged { .. })
        | BusyReason::ObjectMutation(ObjectMutationBusy::LabelMutationPlanChanged { .. })
        | BusyReason::ObjectObservation(ObjectObservationBusy::RsaObjectCreationPlanChanged {
            ..
        }) => (Reference, StateChanged),
        BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignJoinSourceClaimed {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignCallbackActive { .. })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignCallbackActiveOrClosing {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignCallbackAdmissionClosed {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignOperationCallbackActive {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignSessionActivity { .. })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignSessionCallbackActive {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignSessionExecutionActive {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignSessionNativeCallPending {
            ..
        })
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::ForeignSlotCallbackAdmissionClosed { .. },
        )
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignTokenActivity { .. })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignTokenCallbackActive {
            ..
        })
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignTokenResourcesActive {
            ..
        })
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::LiveForeignTokenResourcesRequireCompletion { .. },
        )
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::ReusedForeignSessionCallbackActive { .. },
        )
        | BusyReason::LocalAdmission(LocalAdmissionBusy::ModuleActivity { .. })
        | BusyReason::LocalAdmission(LocalAdmissionBusy::ModuleDraining { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::AdvancedTokenActivity { .. })
        | BusyReason::ModuleLifecycle(
            ModuleLifecycleBusy::AsynchronousSessionRequiresExplicitClose { .. },
        )
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::NativeRecoveryCallPending { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::NativeSessionCallPending { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::NativeTokenCallPending { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::SessionActivity { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::SessionClosePending { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::TokenActivity { .. })
        | BusyReason::ModuleLifecycle(
            ModuleLifecycleBusy::TokenActivityDuringContextAuthentication { .. },
        )
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::TokenActivityDuringSessionClose {
            ..
        })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::TokenAdministration { .. })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::TokenDraining { .. })
        | BusyReason::ModuleLifecycle(
            ModuleLifecycleBusy::UsableSessionPreventsRecoveryFinalization { .. },
        )
        | BusyReason::NativeExecution(NativeExecutionBusy::NotificationCallback { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SerializedBlockingSlotEvent {
            ..
        })
        | BusyReason::NativeExecution(NativeExecutionBusy::SerializedModuleClosing { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SerializedModuleDispatch { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SerializedModuleEventAdmission {
            ..
        })
        | BusyReason::NativeExecution(NativeExecutionBusy::SerializedNativeCallback { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SlotEventPolling { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SlotEventRequestActive { .. })
        | BusyReason::NativeExecution(NativeExecutionBusy::SlotEventSourceInUse { .. })
        | BusyReason::NativeLoading(
            NativeLoadingBusy::DifferentNativeGenerationOrInitializerActive { .. },
        )
        | BusyReason::NativeLoading(NativeLoadingBusy::NativeImageFinalizing { .. })
        | BusyReason::NativeLoading(NativeLoadingBusy::NativeImageInitializationAttemptActive {
            ..
        })
        | BusyReason::NativeLoading(NativeLoadingBusy::NativeImageInitializing { .. })
        | BusyReason::NativeLoading(NativeLoadingBusy::NativeInitializationAttemptActive {
            ..
        }) => (Runtime, ExclusiveConflict),
        BusyReason::ExternalExecution(
            ExternalExecutionBusy::ForeignCollectiveCloseLacksTerminationContract { .. },
        )
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::ForeignNativeExecutionUnresolved { .. },
        )
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignNativeWorkUnresolved {
            ..
        })
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::ForeignSessionCloseLacksTerminationContract { .. },
        )
        | BusyReason::ExternalExecution(ExternalExecutionBusy::ForeignTokenExecutionUnresolved {
            ..
        })
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::ReusedForeignExecutionUnresolved { .. },
        )
        | BusyReason::ExternalExecution(
            ExternalExecutionBusy::UnregisteredForeignNativeResourceRetained { .. },
        )
        | BusyReason::ModuleLifecycle(
            ModuleLifecycleBusy::ModuleFinalizationCompletionUnproven { .. },
        )
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::NativeCallCompletionUnproven {
            ..
        })
        | BusyReason::ModuleLifecycle(ModuleLifecycleBusy::SessionCloseCompletionUnproven {
            ..
        })
        | BusyReason::NativeExecution(NativeExecutionBusy::RuntimeNativeCompletionUnproven {
            ..
        })
        | BusyReason::NativeExecution(
            NativeExecutionBusy::RuntimeWaiterOrFinalizationUnresolved { .. },
        )
        | BusyReason::NativeExecution(NativeExecutionBusy::SlotEventCompletionUnproven {
            ..
        })
        | BusyReason::NativeExecution(NativeExecutionBusy::SlotEventLifecycleUnresolved {
            ..
        }) => (Runtime, SettlementUnknown),
        BusyReason::ExternalExecution(ExternalExecutionBusy::NativeLifecycleReentry { .. })
        | BusyReason::TokenAdministration(TokenAdministrationBusy::TokenRegistryChanged {
            ..
        }) => (Runtime, StateChanged),
        BusyReason::MemoryAccounting(MemoryAccountingBusy::SymmetricByteBudget { .. }) => {
            (Memory, AggregatePressure)
        }
        BusyReason::ObjectCleanup(ObjectCleanupBusy::CreatorMutation { .. })
        | BusyReason::ObjectCleanup(ObjectCleanupBusy::ObjectCatalogue { .. })
        | BusyReason::ObjectCreation(ObjectCreationBusy::UnknownCreatorSessionClosing { .. })
        | BusyReason::ObjectMutation(ObjectMutationBusy::ObjectActivity { .. })
        | BusyReason::ObjectMutation(ObjectMutationBusy::ObjectSelection { .. })
        | BusyReason::ObjectMutation(ObjectMutationBusy::TokenInventory { .. })
        | BusyReason::ObjectMutation(ObjectMutationBusy::TokenMutation { .. })
        | BusyReason::ReferenceRegistry(ReferenceRegistryBusy::ObjectMutation { .. }) => {
            (Reference, ExclusiveConflict)
        }
        BusyReason::ObjectPublication(
            ObjectPublicationBusy::MutationCleanupAwaitsNativeCompletion { .. },
        ) => (Reference, SettlementUnknown),
        BusyReason::ReferenceRegistry(ReferenceRegistryBusy::ReferenceQuotaExceeded { .. }) => {
            (Reference, AggregatePressure)
        }
        BusyReason::SessionAccounting(SessionAccountingBusy::SessionCapacity { .. }) => {
            (Session, AggregatePressure)
        }
        BusyReason::SessionAccounting(
            SessionAccountingBusy::SessionReservationOrRecoveryActive { .. },
        )
        | BusyReason::SessionAccounting(SessionAccountingBusy::UnpublishedNativeSession {
            ..
        })
        | BusyReason::SessionLifecycle(SessionLifecycleBusy::ObjectSearchActive { .. })
        | BusyReason::SessionLifecycle(SessionLifecycleBusy::SessionLifecycleDiagnostic {
            ..
        })
        | BusyReason::SessionLifecycle(SessionLifecycleBusy::SessionTransition { .. }) => {
            (Session, ExclusiveConflict)
        }
        BusyReason::SignatureContinuation(
            SignatureContinuationBusy::SignatureInitDispatchCredit { .. },
        ) => (Operation, AggregatePressure),
    };
    scope::evidence(category, class)
}
pub(crate) fn rejection_evidence(reason: RejectionReason) -> Option<ResourceRefusal> {
    use OwnerCategory::*;
    use RefusalClass::*;
    let (category, class) = match reason {
        RejectionReason::AeadMessages(
            AeadMessagesRejection::AeadMessageFailedExplicitCleanupRequired { .. },
        )
        | RejectionReason::AeadMessages(
            AeadMessagesRejection::AeadOutputStillReferencedByPendingCall { .. },
        )
        | RejectionReason::AeadMessages(AeadMessagesRejection::AeadStreamInitCapturePending {
            ..
        })
        | RejectionReason::CipherContinuation(
            CipherContinuationRejection::CipherOutputStillReferencedByPendingCall { .. },
        )
        | RejectionReason::CipherContinuation(
            CipherContinuationRejection::CipherReturnedOperandsAwaitingRelease { .. },
        )
        | RejectionReason::CipherContinuation(
            CipherContinuationRejection::CipherTicketAlreadyHeldByCaller { .. },
        )
        | RejectionReason::CombinedOperations(
            CombinedOperationsRejection::DualFailedExplicitCleanupRequired { .. },
        )
        | RejectionReason::DigestContinuation(
            DigestContinuationRejection::DigestPendingOutputOwner { .. },
        )
        | RejectionReason::DigestContinuation(
            DigestContinuationRejection::DigestReaderRetirementOccupied { .. },
        )
        | RejectionReason::DigestContinuation(
            DigestContinuationRejection::OperationFailedExplicitCleanupRequired { .. },
        )
        | RejectionReason::KeyAdmission(
            KeyAdmissionRejection::AdmissionFailedExplicitCleanupRequired { .. },
        )
        | RejectionReason::KeyAdmission(
            KeyAdmissionRejection::SessionCloseDuringAdmissionExplicitCleanupRequired { .. },
        )
        | RejectionReason::KeyAdmission(
            KeyAdmissionRejection::SynchronousAdmissionPendingExplicitCloseRequired { .. },
        )
        | RejectionReason::NativeMessages(
            NativeMessagesRejection::GenericMessageRequiresExplicitCleanup { .. },
        )
        | RejectionReason::ObjectCreation(
            ObjectCreationRejection::CreatingSessionClosingOrUncertain { .. },
        )
        | RejectionReason::ObjectSearch(ObjectSearchRejection::NativeSearchStillPending {
            ..
        })
        | RejectionReason::ObjectSearch(ObjectSearchRejection::SearchStreamBatchAlreadyOwned {
            ..
        })
        | RejectionReason::ObjectSearch(ObjectSearchRejection::SearchStreamStillPending {
            ..
        })
        | RejectionReason::OperationRecovery(OperationRecoveryRejection::RecoveryRecordPending {
            ..
        }) => (Operation, ExclusiveConflict),
        RejectionReason::AttributeValues(
            AttributeValuesRejection::TemplateReadCompletionUnknown { .. },
        )
        | RejectionReason::Cancellation(CancellationRejection::CancellationReturnUnproven {
            ..
        })
        | RejectionReason::CipherContinuation(
            CipherContinuationRejection::CipherOutcomeUncertain { .. },
        )
        | RejectionReason::CipherContinuation(
            CipherContinuationRejection::CipherTerminalCompletionUnproven { .. },
        )
        | RejectionReason::ClassicalSignatures(
            ClassicalSignaturesRejection::SignatureCompletionUnproven { .. },
        )
        | RejectionReason::ClassicalSignatures(
            ClassicalSignaturesRejection::VerificationCompletionUnproven { .. },
        )
        | RejectionReason::Detachment(DetachmentRejection::DetachmentNativeStateUncertain {
            ..
        })
        | RejectionReason::DigestContinuation(
            DigestContinuationRejection::DigestInputCompletionUnproven { .. },
        )
        | RejectionReason::KeyAdmission(
            KeyAdmissionRejection::JoinedAdmissionOutputContractUnresolved { .. },
        )
        | RejectionReason::KeyDerivation(KeyDerivationRejection::DerivationCompletionUnknown {
            ..
        })
        | RejectionReason::ObjectCreation(ObjectCreationRejection::KemCompletionUnknown {
            ..
        })
        | RejectionReason::ObjectCreation(ObjectCreationRejection::UnwrapCompletionUnknown {
            ..
        })
        | RejectionReason::ObjectObservation(
            ObjectObservationRejection::RsaGenerationCompletionUnknown { .. },
        )
        | RejectionReason::ObjectPublication(
            ObjectPublicationRejection::NativeOutputCompletionUnknown { .. },
        )
        | RejectionReason::ObjectSearch(ObjectSearchRejection::SearchOutcomeUncertain { .. })
        | RejectionReason::OperationRecovery(
            OperationRecoveryRejection::RecoveryOutcomeUncertain { .. },
        )
        | RejectionReason::PostQuantumKeys(
            PostQuantumKeysRejection::PqcSignatureCompletionUnproven { .. },
        )
        | RejectionReason::PostQuantumKeys(
            PostQuantumKeysRejection::PqcVerificationCompletionUnproven { .. },
        )
        | RejectionReason::PostQuantumKeys(
            PostQuantumKeysRejection::PqcVerifysignatureCompletionUnproven { .. },
        )
        | RejectionReason::Restoration(RestorationRejection::RestorationTransferUncertain {
            ..
        })
        | RejectionReason::SignatureContinuation(
            SignatureContinuationRejection::CompetingSignatureInitOutcomeUncertain { .. },
        )
        | RejectionReason::SignatureContinuation(
            SignatureContinuationRejection::SignatureNativeTerminationUncertain { .. },
        ) => (Operation, SettlementUnknown),
        RejectionReason::ExternalExecution(
            ExternalExecutionRejection::ForeignDrainingRuntime { .. },
        )
        | RejectionReason::ExternalExecution(ExternalExecutionRejection::ForeignDrainingSlot {
            ..
        })
        | RejectionReason::ExternalExecution(ExternalExecutionRejection::ForeignSessionsActive {
            ..
        })
        | RejectionReason::ModuleLifecycle(ModuleLifecycleRejection::ForeignDrainingSession {
            ..
        })
        | RejectionReason::NativeExecution(
            NativeExecutionRejection::NotificationRetirementOwnerOccupied { .. },
        )
        | RejectionReason::NativeExecution(NativeExecutionRejection::SlotEventAdmissionClosed {
            ..
        })
        | RejectionReason::NativeLoading(
            NativeLoadingRejection::ExternalImageAlreadyHasARuntime { .. },
        ) => (Runtime, ExclusiveConflict),
        RejectionReason::ExternalExecution(
            ExternalExecutionRejection::ForeignEventCompletionUnproven { .. },
        )
        | RejectionReason::ModuleLifecycle(ModuleLifecycleRejection::NativeStateUncertain {
            ..
        })
        | RejectionReason::NativeExecution(
            NativeExecutionRejection::NativeFrameCompletionUnproven { .. },
        )
        | RejectionReason::NativeExecution(
            NativeExecutionRejection::SlotEventCompletionUnproven { .. },
        )
        | RejectionReason::NativeExecution(
            NativeExecutionRejection::SlotEventNativeReturnUnproven { .. },
        ) => (Runtime, SettlementUnknown),
        RejectionReason::ObjectMutation(ObjectMutationRejection::DestinationQuotaExceeded {
            ..
        })
        | RejectionReason::ReferenceRegistry(
            ReferenceRegistryRejection::ReferenceQuotaExceeded { .. },
        ) => (Reference, IntrinsicLimit),
        RejectionReason::ObjectMutation(ObjectMutationRejection::ObjectDestinationReserved {
            ..
        }) => (Reference, ExclusiveConflict),
        RejectionReason::ObjectSearch(ObjectSearchRejection::InventoryByteQuota { .. }) => {
            (Memory, IntrinsicLimit)
        }
        RejectionReason::SessionAccounting(
            SessionAccountingRejection::LiveProviderSessionCollision { .. },
        )
        | RejectionReason::SessionAccounting(
            SessionAccountingRejection::ModuleSessionAdmissionClosed { .. },
        )
        | RejectionReason::SessionAccounting(
            SessionAccountingRejection::PendingCloseHandleCollision { .. },
        )
        | RejectionReason::SessionAccounting(
            SessionAccountingRejection::RecoveryAlreadyStarted { .. },
        )
        | RejectionReason::SessionAccounting(SessionAccountingRejection::SessionsActive {
            ..
        })
        | RejectionReason::SessionLifecycle(
            SessionLifecycleRejection::SessionCloseAlreadyAttempted { .. },
        )
        | RejectionReason::SessionLifecycle(
            SessionLifecycleRejection::SessionClosingOrCloseFailed { .. },
        )
        | RejectionReason::TokenAdministration(
            TokenAdministrationRejection::TargetTokenSessionsActive { .. },
        ) => (Session, ExclusiveConflict),
        RejectionReason::SessionAccounting(SessionAccountingRejection::SessionLimit { .. }) => {
            (Session, IntrinsicLimit)
        }
        RejectionReason::SessionLifecycle(
            SessionLifecycleRejection::SequenceOutcomeUncertain { .. },
        )
        | RejectionReason::SessionLifecycle(SessionLifecycleRejection::SessionStateUncertain {
            ..
        }) => (Session, SettlementUnknown),
        _ => return None,
    };
    Some(scope::evidence(category, class))
}
