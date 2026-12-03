// SPDX-License-Identifier: Apache-2.0
//! Stable procfs names shared by PKCS#11 modules and verification components.
use super::FileIdentity;
use crate::{Error, NativeLoadingRejection, RejectionReason, Result};
use std::{
    collections::{btree_map::Entry, BTreeMap},
    fs::File,
    os::fd::AsRawFd,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

// dlclose does not guarantee that an image or its loader-name aliases disappear.
// Keep each published descriptor open until process exit. The inode remains
// pinned too, so a later file cannot acquire the identity used as this map's key.
// Retain one descriptor per distinct file, not one per open or failed lookup.
static SOURCES: OnceLock<Mutex<BTreeMap<FileIdentity, File>>> = OnceLock::new();

pub(super) fn loader_path(file: &File, identity: FileIdentity) -> Result<PathBuf> {
    let mut sources = SOURCES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| Error::Poisoned)?;
    let retained = match sources.entry(identity) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => {
            // Duplicate this verified open file, never reopen a mutable pathname.
            // No library load, native callback or cryptographic call occurs under
            // the registry lock. The duplicate is used only as a loader name.
            let retained = file.try_clone().map_err(|_| {
                Error::Rejected(RejectionReason::NativeLoading(
                    NativeLoadingRejection::ModuleFile,
                ))
            })?;
            entry.insert(retained)
        }
    };
    let descriptor = retained.as_raw_fd();
    drop(sources);
    Ok(PathBuf::from(format!("/proc/self/fd/{descriptor}")))
}
