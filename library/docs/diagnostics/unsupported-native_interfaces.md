Cause contracts for `NativeInterfacesUnsupported`.


The [Error](crate::Error) documentation defines the common effect and recovery
contract, including typed handling. The sites below locate the check within its
actual implementation owner; they are not a claim that the complete public request
is pre-dispatch. A cause shared by several sites has no single global phase.


A function table's version prefix does not identify the layout of its functions.
Fe11 interprets a selected 3.x table only when its interface name is `PKCS 11`.
Native selection errors keep their original return code; they do not trigger an
attempt to select another interface.

## Causes and local owners


<a id="cause-FunctionTableVersion"></a>

### `FunctionTableVersion`

The announced version has no supported standard layout. This check precedes
the name check for unsupported major versions; no unknown function suffix is read.


Local detection/handling phase and implementation owner:

- `table_from_interface` (module-level helper) — `src/interfaces.rs`. Enclosing match alternative: `_`.

<a id="cause-NonStandardInterface"></a>

### `NonStandardInterface`

`table_from_interface` in `src/interfaces.rs` observes a 3.x version and a name
other than `PKCS 11`. The version prefix alone is insufficient to interpret the
remaining table. Fe11 reports this cause before copying any standard function
layout and does not retry through another interface.

This can follow a successful `C_GetInterface` in `ProviderDefault` selection;
it is an unsupported interface ABI, not a native error or a claim that the
provider is nonconforming. A null name instead produces `NullInterfaceName`.
No initialized module is returned to the caller on this selection error.

If the provider also exposes a standard interface, the application can explicitly
select its version and flags with `InterfaceSelection::Standard`. Standard
interfaces can still expose vendor-defined mechanisms. Provider-default fallback
to `C_GetFunctionList` for an absent export, successful null interface or version
below 3 remains unchanged; this cause does not add a fallback for a 3.x table.

Local detection/handling phase and implementation owner:

- `table_from_interface` (module-level helper) — `src/interfaces.rs`. Enclosing match alternative: `(3, minor)`; true branch of `!standard_name(selected.pInterfaceName)?`.
