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
