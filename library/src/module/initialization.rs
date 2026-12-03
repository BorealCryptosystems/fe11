// SPDX-License-Identifier: Apache-2.0
//! Owned initialization callbacks and explicitly declared extension arguments.

use crate::allocation::native::NativeAllocation;
use crate::mechanism_extension::{GraphStorage, OwnedGraph};
use crate::{Error, ExtensionParameters, Result, SymmetricLimits};
use fe11_sys::{CK_C_INITIALIZE_ARGS, CK_VOID_PTR};
use std::sync::Arc;

/// Exact PKCS#11 application mutex callbacks. Null or partial selections are
/// transmitted unchanged so C_Initialize can report CKR_ARGUMENTS_BAD itself.
/// Construct an InitializationMutexes owner before installing these functions.
#[derive(Clone, Copy, Default)]
pub struct InitializationMutexFunctions {
    /// Create a native mutex and write its application-owned handle.
    pub create: fe11_sys::CK_CREATEMUTEX,
    /// Destroy a handle allocated by the matching create callback.
    pub destroy: fe11_sys::CK_DESTROYMUTEX,
    /// Acquire the application-owned mutex.
    pub lock: fe11_sys::CK_LOCKMUTEX,
    /// Release the application-owned mutex.
    pub unlock: fe11_sys::CK_UNLOCKMUTEX,
}
impl InitializationMutexFunctions {
    // Compare the exact addresses supplied, not semantic function identity.
    // Copy packed native fields into this aligned value before inspecting them.
    fn addresses(self) -> [usize; 4] {
        [
            self.create.map_or(0, |f| f as usize),
            self.destroy.map_or(0, |f| f as usize),
            self.lock.map_or(0, |f| f as usize),
            self.unlock.map_or(0, |f| f as usize),
        ]
    }
    fn complete(self) -> bool {
        self.create.is_some()
            && self.destroy.is_some()
            && self.lock.is_some()
            && self.unlock.is_some()
    }
}

/// Retains the application runtime needed by its mutex callbacks through
/// C_Finalize. An uncertain native lifetime retains this owner with the image.
/// This is separate from pReserved; no context pointer is invented for callbacks.
pub struct InitializationMutexes {
    functions: InitializationMutexFunctions,
    _owner: Box<dyn Send + Sync>,
}
impl InitializationMutexes {
    /// Bind the callbacks to their runtime owner. Use `()` for functions whose
    /// code and state already have process lifetime; no callback is invoked here.
    /// This autonomous owner is constructed before selecting a module budget.
    /// Opening moves it without copying its allocation; its application-owned
    /// storage is separate from the credited native initialization descriptor.
    ///
    /// # Safety
    /// Every supplied function must obey the PKCS#11 mutex ABI and semantics,
    /// including valid output pointers, mutex ownership and native-thread use.
    /// The owner must retain all code and state needed until its destruction,
    /// including any dynamically loaded callback image. Callbacks must not
    /// unwind across C or reenter Fe11/native operations on the same instance;
    /// they may be invoked while its dispatch/lifecycle locks are held. Native
    /// mutex allocations must be destroyed by the matching application callback,
    /// never by a different allocator. Partial selections must remain safe if a
    /// module invokes a supplied callback before returning an initialization error.
    pub unsafe fn new<T: Send + Sync + 'static>(
        functions: InitializationMutexFunctions,
        owner: T,
    ) -> Self {
        Self {
            functions,
            _owner: Box::new(owner),
        }
    }
    pub(crate) fn complete(&self) -> bool {
        self.functions.complete()
    }
}

enum Storage {
    Graph(OwnedGraph),
    External {
        // This owner, not the projected address, establishes Rust lifetime.
        _owner: NativeAllocation<dyn Send>,
        pointer: CK_VOID_PTR,
    },
}

/// An initialization extension retained through finalization, including pending
/// or uncertain outcomes. No standard PKCS#11 meaning is inferred for pReserved.
/// The usual opening path supplies NULL when this owner is not selected.
pub struct InitializationReserved {
    storage: Storage,
}

// SAFETY: graph pointers address owned stable allocations. The external
// constructor requires the same lifetime and cross-thread native-use contract.
// Rust never dereferences the external pointer; inspection is behind the image
// owner's mutex. Concurrency inside native code remains part of that contract.
unsafe impl Send for InitializationReserved {}

impl InitializationReserved {
    /// Copy a declared, aligned graph, including its internal pointers.
    /// The supplied limit accounts for this independently owned argument graph;
    /// it is not the module's later operation-buffer budget.
    ///
    /// # Safety
    /// The graph must represent the exact initialization ABI of the selected
    /// native module. Its pointer directions, extents and alignments must be
    /// truthful. Native use must be safe in the requested concurrency mode for
    /// as long as the module can retain the graph, including beyond an unproven
    /// Finalize. Fe11 cannot verify those ABI assertions. Input blocks and all
    /// relocation fields (including in Output/InOut blocks) must remain immutable
    /// throughout that lifetime. No native thread may concurrently write those
    /// bytes during inspection. Adjacent mutable output bytes are not inspected.
    pub unsafe fn graph(
        parameters: ExtensionParameters<'_>,
        limits: SymmetricLimits,
    ) -> Result<Self> {
        let budget = Arc::new(crate::symmetric::memory::Budget::new(limits)?);
        let mut required = OwnedGraph::allocation_bytes(&parameters)?;
        loop {
            let mut prepaid = budget.reserve(required)?;
            let storage = GraphStorage::allocate(&parameters)?;
            let actual = storage.allocated_bytes()?;
            if actual > required {
                drop(storage);
                drop(prepaid);
                required = actual;
                continue;
            }
            prepaid.release(required - actual);
            return Ok(Self {
                storage: Storage::Graph(storage.bind(&mut prepaid)?),
            });
        }
    }

    /// Retain an external ABI owner that cannot be represented as a byte graph.
    /// The projection is evaluated once, before loading any native module.
    ///
    /// # Safety
    /// `project` must return the correct, stable pReserved address for the
    /// selected module, owned or otherwise retained by `owner`. All reachable
    /// storage must remain valid until owner destruction and must permit the
    /// module's reads/writes, including use on native threads. Native code must
    /// not destroy Rust allocations. The owner must also retain any external
    /// runtime needed by its projected object. The projected address must retain
    /// valid provenance after the callback returns; neither moving this owner
    /// nor erasing its type creates a new borrow of the pointee. If projection
    /// unwinds, no outstanding use may conflict with destruction of the owner.
    /// No safe raw-address entry exists.
    pub unsafe fn external<T: Send + 'static>(
        owner: Box<T>,
        project: unsafe fn(*mut T) -> CK_VOID_PTR,
    ) -> Self {
        // Establish raw ownership before projection. If project unwinds, this
        // local guard still destroys the unsubmitted allocation exactly once.
        let owner = NativeAllocation::from_box(owner);
        // SAFETY: the caller supplies the stable, provenance-preserving projection.
        let pointer = unsafe { project(owner.as_ptr()) };
        Self {
            storage: Storage::External {
                _owner: owner.erase(),
                pointer,
            },
        }
    }

    fn pointer(&mut self) -> CK_VOID_PTR {
        match &mut self.storage {
            Storage::Graph(graph) => graph.projection().0,
            Storage::External { pointer, .. } => *pointer,
        }
    }

    fn unchanged(&self) -> bool {
        match &self.storage {
            Storage::Graph(graph) => graph.unchanged(),
            Storage::External { .. } => true,
        }
    }
}

/// The native argument descriptor also has a stable address after Initialize.
/// No reference to it escapes Rust; native retention is covered by the image.
pub(crate) struct InitializationFrame {
    pub(crate) args: NativeAllocation<CK_C_INITIALIZE_ARGS>,
    mutexes: Option<InitializationMutexes>,
    reserved: Option<InitializationReserved>,
    pointer: CK_VOID_PTR,
    flags: fe11_sys::CK_FLAGS,
    // The descriptor and enclosing stable frame can outlive a refused or
    // uncertain Initialize. Keep their module-resident charge with that frame.
    _credit: crate::symmetric::memory::ResidentCredit,
}

// SAFETY: both descriptor and projected storage are owned at stable addresses.
// Callback owners are Send + Sync; their unsafe constructor covers native thread
// use and executable-code lifetime. Rust inspection takes the image's mutex.
unsafe impl Send for InitializationFrame {}

impl InitializationFrame {
    pub(crate) const fn allocation_bytes() -> usize {
        std::mem::size_of::<Self>() + std::mem::size_of::<CK_C_INITIALIZE_ARGS>()
    }

    pub(crate) fn new(
        flags: fe11_sys::CK_FLAGS,
        mut reserved: Option<InitializationReserved>,
        mutexes: Option<InitializationMutexes>,
        credit: crate::symmetric::memory::ResidentCredit,
    ) -> Result<Self> {
        let pointer = reserved
            .as_mut()
            .map_or(std::ptr::null_mut(), InitializationReserved::pointer);
        let functions = mutexes
            .as_ref()
            .map_or(InitializationMutexFunctions::default(), |m| m.functions);
        Ok(Self {
            args: NativeAllocation::from_box(crate::allocation::boxed(CK_C_INITIALIZE_ARGS {
                flags,
                CreateMutex: functions.create,
                DestroyMutex: functions.destroy,
                LockMutex: functions.lock,
                UnlockMutex: functions.unlock,
                pReserved: pointer,
            })?),
            reserved,
            mutexes,
            pointer,
            flags,
            _credit: credit,
        })
    }

    pub(crate) fn validate_return(&self) -> Result<()> {
        // The input-only descriptor may remain retained after Initialize. Read
        // only its fields, never form a reference to the entire native object.
        // SAFETY: ordinary return permits inspection of these immutable input
        // fields. Their retained owner keeps them live; unaligned copies also
        // support the packed Windows ABI. No callback or pointee is followed.
        let (create, destroy, lock, unlock, flags, reserved) = unsafe {
            let args = self.args.as_ptr();
            (
                std::ptr::addr_of!((*args).CreateMutex).read_unaligned(),
                std::ptr::addr_of!((*args).DestroyMutex).read_unaligned(),
                std::ptr::addr_of!((*args).LockMutex).read_unaligned(),
                std::ptr::addr_of!((*args).UnlockMutex).read_unaligned(),
                std::ptr::addr_of!((*args).flags).read_unaligned(),
                std::ptr::addr_of!((*args).pReserved).read_unaligned(),
            )
        };
        let observed = InitializationMutexFunctions {
            create,
            destroy,
            lock,
            unlock,
        };
        let expected = self
            .mutexes
            .as_ref()
            .map_or(InitializationMutexFunctions::default(), |m| m.functions);
        if flags != self.flags
            || reserved != self.pointer
            || observed.addresses() != expected.addresses()
            || !self
                .reserved
                .as_ref()
                .map_or(true, InitializationReserved::unchanged)
        {
            return Err(Error::Rejected(crate::RejectionReason::ModuleLifecycle(
                crate::ModuleLifecycleRejection::InitializationArgumentGraphChanged,
            )));
        }
        Ok(())
    }
}
