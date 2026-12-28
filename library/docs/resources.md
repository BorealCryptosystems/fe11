# Configure resources once, override individual calls

`ModuleOptions.resources` holds the resource preferences inherited by a module's
sessions. Supply them once with the other opening choices. The module's existing
`CryptoLimits` also supplies the default `InputLimits`. Read the selected values
with `resource_defaults()` and `input_defaults()` on a module or session.

Methods that accept resource overrides have one final
`Option<&ResourceOverrides>` argument. `None` uses the owner's preferences.
`Some(&overrides)` replaces only the fields that are present and read by that
method. The same override can be reused across calls without changing the module.

```rust,no_run
use fe11::{HashAlgorithm, InputLimits, PreparedDigest, ResourceOverrides, Result, Session};

pub fn hash_with_module_preferences(session: &Session, message: &[u8]) -> Result<PreparedDigest> {
    session.digest(HashAlgorithm::Sha256, message, None)
}

pub fn hash_with_selected_input_bounds(
    session: &Session,
    message: &[u8],
    selected: InputLimits,
) -> Result<PreparedDigest> {
    let resources = ResourceOverrides {
        input: Some(selected),
        ..ResourceOverrides::default()
    };
    session.digest(HashAlgorithm::Sha256, message, Some(&resources))
}
```

`ResourceOverrides::default()` contains only absent fields, not numeric defaults.
Prefer `None` when there is no override. A zero remains zero; it never means
unlimited. `search: Some(SearchPlan { maximum_objects: None, batch_size })`
explicitly selects a search with no result-count ceiling.

## Fields and scope

| Override | Inherited value | Scope |
| --- | --- | --- |
| `input` | Module crypto ceilings, or the standalone verification engine's input preference | Pieces and bytes supplied to one call |
| `templates` | `ResourceDefaults.templates` | Direct attribute templates |
| `search` | `ResourceDefaults.search` | Complete-search result count and native batch size |
| `flat_batch_bytes` | Same field in `ResourceDefaults` | Logical capacities of a grouped flat-attribute read |
| `otp` | Same field in `ResourceDefaults` | Native OTP descriptors and value bytes |
| `records` | Module preference, or the detached operation's retained bounds | Record bytes, messages and fragments |
| `interface_inventory` | Builder preference | Explicit interface inventory before opening |
| `state_capture_bytes` | Module preference | Maximum native state length when capture starts |
| `maximum_output` | Module preference | Retained output maximum for the relevant begin-signature, MAC or recover operation |

Each method's **Resources read** section identifies its fields. Other fields
have no effect. In particular, `iter_native_objects` reads only the batch size
from `search`; it does not apply `search.maximum_objects`. A method with an
explicit `output_capacity` uses that capacity and ignores `maximum_output`.

Concrete observation/admission plans retain their own explicit values. Preparing
and reusing such a plan is an application choice; the common override does not
rewrite its selections or before/after phases. Physical buffer capacities and
length-only requests also remain explicit.

## Ownership and continuation

The override is borrowed only during the call. An operation retains the concrete
values it already needs, not the override object. An update's override does not
alter another ticket, a later poll or a completed snapshot. Output maxima fixed
at operation start remain fixed through capture and restoration.

An input override on a module remains subject to that module's `CryptoLimits`.
The standalone verification engine has a different contract: its opening value
is a preference, not a ceiling. An explicit input override may be larger. Calls
through a PKCS#11 module continue to use the module's input contract.

## Migrating from 0.1.1

Keep the existing method name. Replace its former resource arguments with a
`ResourceOverrides` containing those exact values, passed as the final argument.
Leave the other arguments in their existing relative order. For example,
`find_native_objects(template, template_limits, search_plan)` becomes
`find_native_objects(template, Some(&resources))`, with `templates` and `search`
set in `resources`. Once the values match the module preferences, use `None`.

Supply all eight `ResourceDefaults` fields in `ModuleOptions`; they represent 17
numeric choices, including the optional search count. `VerifyEngine::builder`
also takes an `InputLimits` preference after its path and integrity arguments.
The complete configuration recipe is in [module setup](how-to/module-setup.md).
Session and AdvancedSession keep their existing operation entry points.

## Finding the holders behind an admission failure

Keep the module view that issued the request. For a direct refusal, call
`error.resource_refusal()`. For a compound failure, inspect
`error.resource_causes()` in operation and cleanup order. The iterator signals
`Truncated` after sixteen levels. The original branches remain accessible.

```rust,no_run
/// Inspect only initialized rows. An absent match never authorizes a retry.
pub fn inspect_denial(
    module: &fe11::Module,
    refusal: &fe11::ResourceRefusal,
    mut observe: impl FnMut(fe11::ResourceOwner),
) -> std::result::Result<(fe11::Coverage, fe11::Freshness, fe11::OtherOwners), fe11::OwnerQueryError> {
    let mut rows = [None; 16];
    let mut query = fe11::OwnerQuery::for_refusal(refusal);
    loop {
        let page = module.resource_owners(query, &mut rows)?;
        for row in rows[..page.count].iter().flatten() {
            observe(*row);
        }
        match page.next() {
            Some(next) => query = next,
            None => return Ok((page.coverage, page.freshness, page.other)),
        }
    }
}
```

Use `OwnerQuery::all()` to start an independent inventory. A page reads at most
64 slots and at most four per supplied element. Only the initialized prefix
belongs to the current page. An empty prefix may have a continuation. Discard
the buffer on a query error. A partial traversal never proves absence, even
when there is no next page.

Compare a row's opaque ID with `ResourceIdentity::resource_owner_id` on the
resource you hold. For example, the session that consumed the last available
credit may be identified by its ID. Under aggregate pressure several owners
can contribute. A direct conflict can name a specific observed owner.
`SameRevision` concerns contributions to the limiting account. A row's state
can still change independently. `ChangedSinceRefusal` describes current
holders. `Uncorrelated` supplies no historical guarantee.

A runtime owner can inspect its own generation and retained predecessors.
An ordinary client sees its own resources and presence indicators for others.
These anonymous indicators accumulate from the refusal and all pages already
examined. They can remain set after release, even on a page that examined zero
slots. Check freshness and start a new inventory to observe current holders.
The byte charge and five capacities describe the entire index. Missing counts
cover selected categories only, with presence bits for clients.

Use the original view for every page. A successor cannot use an older cursor.
IDs grant no capability. Use the actual session, ticket, or returned value
and check its current state before cleanup. A retained entry may have
returned its quota while still protecting an outstanding native loan.

The builder's `owner_diagnostic_capacity` sets the total number of slots.
Zero leaves the query available with incomplete coverage. Querying the
preallocated index uses the caller's storage and makes no module calls.

### Sizing the shared byte budget

The configured byte ceiling covers both operations and resident diagnostics.
The index charges its control block, shared counters, slot storage and free
lists once. A successor reuses the account. Setting the capacity to zero
removes slot storage and keeps the fixed control block. If the requested
table cannot be represented or reserved within the ceiling, the page reports
incomplete coverage. The page's accounting field reports the actual index
charge. It is already included in the ceiling.

An admission includes the resident floor and the actual sizes of its owned
buffers and credited containers, including error storage. A configuration
near a previous threshold may need more bytes on a different release, target
or compiler. When a request exceeds the ceiling even without other callers,
waiting cannot admit it. Inspect the requested and available limits before
changing the configuration. For transient pressure, inspect the contributors
and release a held result or complete an operation through its original API.

By default the index has 28 slots per session up to 64 sessions, plus 131
slots. At 64 sessions this is 1,923 slots, roughly 360 KiB on x86-64 Linux.
Use the reported byte count for your build. Storage is reserved before
operations compete for remaining bytes. Choose fewer slots to preserve
more capacity for payloads. The fixed header must fit even at zero slots.

An error reason alone cannot identify a holder. An unobserved conflict or
state change yields an unavailable attribution. Consult the independent
inventory separately if needed. A transition during observation also
prevents an assertion of stable membership.

A keyed entry needs a free row and a clock for its account. If other
accounts hold all four candidate clocks, the entry stays pending even
when rows are free. Pages for that category report a `Capacity` gap and
a filtered query may have no revision available. Inactive clocks can
be reused.

Callback code can read the index. New reservations made during a callback
also stay pending to avoid waiting for a free slot. In either case, the
responsible ledger can publish the entry under its original ID on a later
visit when capacity is available. Releasing the reservation clears the gap.
If the ledger cannot revisit the holder, the gap can last as long as the
reservation itself.

For reference quotas, a pending reservation counts its remaining units.
Publishing a reference transfers one unit and aliases share that identity.

The 0.3.0 diagnostics reserve `ObservationGap::DomainExpired` for future
use. Check the page coverage and freshness independently. A nonempty anonymous
indicator describes what was observed during the scan or at refusal.
