// SPDX-License-Identifier: Apache-2.0
//! Mark only values leaving a successful call. Prepared output containers
//! can outlive a failed attempt and remain unavailable to the application.
//! Updating their projection neither returns credit nor accesses payloads.
use crate::symmetric::memory::{Buffer, Credit};

pub(crate) trait Delivered {
    fn delivered(&mut self);
}
impl Delivered for Credit {
    fn delivered(&mut self) {
        self.publish_output()
    }
}
impl<T: Delivered> Delivered for Option<T> {
    fn delivered(&mut self) {
        if let Some(value) = self {
            value.delivered()
        }
    }
}
impl<T: Delivered> Delivered for Vec<T> {
    fn delivered(&mut self) {
        for value in self {
            value.delivered()
        }
    }
}
impl<T: Delivered> Delivered for crate::CreatedObjects<T> {
    fn delivered(&mut self) {
        if let Ok(value) = &mut self.observation {
            value.delivered()
        }
    }
}
impl Delivered for Buffer {
    fn delivered(&mut self) {
        self.publish_output()
    }
}
pub(crate) fn deliver<T: Delivered>(mut value: T) -> T {
    value.delivered();
    value
}
macro_rules! delivers {
    ($ty:ty,$($field:tt),+) => {
        impl $crate::owners::Delivered for $ty {
            fn delivered(&mut self) {
                $($crate::owners::Delivered::delivered(&mut self.$field);)+
            }
        }
    };
}
pub(crate) use delivers;
