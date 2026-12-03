// SPDX-License-Identifier: Apache-2.0
pub fn check() {
    fn require_send<T: Send>() {}
    require_send::<fe11::NativeMessageResults>();
    require_send::<fe11::NativeMessageResult>();
    require_send::<fe11::OperationProgress>();
}
