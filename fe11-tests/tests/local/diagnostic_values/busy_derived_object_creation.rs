// SPDX-License-Identifier: Apache-2.0
//! Public DerivedObjectCreationBusy values retain identity through category conversion.
use fe11::{BusyReason, DerivedObjectCreationBusy, Error};

#[test]
fn variants_preserve_category_and_payload() {
    let cases = [
        DerivedObjectCreationBusy::KeaCreationPlanChanged,
        DerivedObjectCreationBusy::Sp800CreationPlanChanged,
        DerivedObjectCreationBusy::DerivationCreationPlanChanged,
        DerivedObjectCreationBusy::KeyTransportCreationPlanChanged,
    ];
    for value in cases {
        let category: BusyReason = value.into();
        assert!(matches!(category, BusyReason::DerivedObjectCreation(actual) if actual == value));
        let error = Error::Busy(category, fe11::ResourceRefusal::unavailable());
        assert_eq!(error.clone(), error);
        assert!(
            matches!(&error, Error::Busy(BusyReason::DerivedObjectCreation(actual), _) if *actual == value)
        );
        assert!(!value.to_string().is_empty());
        assert!(!category.to_string().is_empty());
        assert!(!error.to_string().is_empty());
        assert!(!format!("{value:?}").is_empty());
    }
}
