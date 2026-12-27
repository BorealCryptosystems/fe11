// SPDX-License-Identifier: Apache-2.0
//! Public CallbacksRejection values retain identity through category conversion.
use fe11::{CallbacksRejection, Error, RejectionReason};

#[test]
fn variants_preserve_category_and_payload() {
    let cases = [
        CallbacksRejection::NotificationPreparationConsumed,
        CallbacksRejection::NotificationRegistryAllocation,
        CallbacksRejection::NotificationRegistryCountOverflow,
        CallbacksRejection::NotificationRegistryStorageOverflow,
        CallbacksRejection::NotificationRegistryWithdrawn,
        CallbacksRejection::NotificationRetainedStorageOverflow,
        CallbacksRejection::NotificationSessionBinding,
    ];
    for value in cases {
        let category: RejectionReason = value.into();
        assert!(matches!(category, RejectionReason::Callbacks(actual) if actual == value));
        let error = Error::Rejected(category, None);
        assert_eq!(error.clone(), error);
        assert!(
            matches!(&error, Error::Rejected(RejectionReason::Callbacks(actual), _) if *actual == value)
        );
        assert!(!value.to_string().is_empty());
        assert!(!category.to_string().is_empty());
        assert!(!error.to_string().is_empty());
        assert!(!format!("{value:?}").is_empty());
    }
}
