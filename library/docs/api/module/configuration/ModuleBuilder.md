Owned module settings. Construction and setters perform no native calls.
Every opening choice must be supplied before any optional setter is used.

`ModuleOptions.resources` supplies the initial preferences inherited by sessions.
The builder's `resource_defaults()` setter can replace them before opening or
observation.
`observe_interfaces(None)` uses its `interface_inventory` field;
`observe_interfaces(Some(&overrides))` uses a present override for that observation.
Overrides are borrowed for the call and do not modify the builder. File loading
requires a matching SHA-256 reference; process-export selection uses the
application's previously loaded images.

Opening and observation discover interfaces directly. Visible exports need not
belong to the same native runtime, so discovery does not reserve their lifecycle
or serialize them with existing instances. The application must respect the
module's native concurrency contract, including exclusion of concurrent Finalize,
until table and interface metadata have been copied. Retaining the library image
prevents unloading; it does not provide that lifecycle coordination. Once the
initializer is identified, runtime ownership and initialization are coordinated
separately. The selected initialization policy governs subsequent instance calls.

```no_run
use fe11::{InterfaceSelection, Module, ModuleConfig, ModuleOptions, Result, SymmetricLimits};
fn configured(config: ModuleConfig, options: ModuleOptions) -> Result<Module> {
    Module::builder(config, options)
        .interface(InterfaceSelection::Standard {
            version: (3, 2),
            required_flags: 0,
        })
        .symmetric_limits(SymmetricLimits {
            maximum_buffer_bytes: 8 << 20,
        })
        .open()
}
```

## Linux loader resources

Preparing a file for native loading retains one descriptor per distinct file
identity until process exit, including failed load attempts. Repeated opens
reuse its stable loader name. This prevents an image retained by the operating
system from being confused with a later file. The descriptor also keeps the
file inode and its storage alive if the file is unlinked or replaced. Closing
a module still finalizes it according to its ownership contract.
