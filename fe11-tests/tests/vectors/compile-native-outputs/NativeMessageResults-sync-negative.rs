// SPDX-License-Identifier: Apache-2.0
fn require_sync<T: Sync>() {}
pub fn check() { require_sync::<fe11::NativeMessageResults>(); }
