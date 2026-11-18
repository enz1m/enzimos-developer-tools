# Optional developer environments

## Package and privilege boundary

Profiles are optional, independently selectable groups. A tiny installed backend
provides capabilities, read-only status and digest-bound review/apply jobs; it has
no resident process when idle. Native Settings supplies the UI and system polkit
supplies administrator authorization. Agent/MCP consent does not replace polkit.

A review binds caller UID, profile selection, installed package database, exact
available package versions, signed extension payload and integration state.
Revalidate under the transaction lock immediately before committing. A caller
cannot supply package names, URLs, shell commands, service names or another UID.
Interrupted package transactions are uncertain and require inspection, never
automatic replay. Cancellation is allowed before package commit begins.

The OS currently installs a frozen signed package cohort, while its ordinary
mirror configuration points to rolling Arch repositories. Optional developer
setup must not blindly synchronize those mirrors and install newer dependencies
into that base. Developer extension bundles are therefore tied to a reviewed OS
cohort and signed package closure. An incompatible base requires an OS update.
Local demo bundles exercise the same admission rules as hosted release bundles.
Hosting/production signing is a separate release operation.

## Per-user setup

Rootless containers receive nonoverlapping subordinate UID/GID ranges. Existing
valid mappings are preserved. Allocation is serialized across both databases and
records only lines created by this integration. Partial, overlapping or malformed
existing state requires review. No docker group, privileged socket, global user
linger or automatically started container daemon is installed.

Language runtimes use mise, with explicit project trust. No project-configured
hooks, tasks, plugins or tools execute because a folder was opened. Shell
integration is opt-in and owned by the preset; user startup files are not rewritten
silently. Runtime downloads remain normal-user operations and expose provenance.

Virtual machines use qemu:///session and user-owned disk storage by default.
Root-equivalent libvirt groups and globally writable KVM/storage permissions are
not granted. System networking/storage requires a separate polkit-controlled
libvirt action; session users use rootless networking instead.

## Removal

The receipt distinguishes packages that existed before setup from newly installed
explicit profile packages. Shared tools, upgraded packages and unowned dependencies
remain installed unless a fresh independent removal review selects them. Personal
projects, container storage, VM disks and downloaded runtime caches are retained.
Data cleanup is a separate ordinary-user action with exact scope and confirmation;
subordinate IDs are not revoked while their container files remain in use.

## Desktop integration

The Files producer has implemented bounded repository/branch/worktree metadata without executing Git helpers. Explicit project commands use a separate
user-selected GIO handler; project trust never implicitly permits runtime tasks. Filesystem events debounce refreshes; navigation cancels old queries.
The requested background-app integration exposes verified unit identity, reason,
active work and stop consequences. These frontend contracts require separate
installed integration checks.

## Sources

- [Podman rootless tutorial](https://github.com/podman-container-tools/podman/blob/main/docs/tutorials/rootless_tutorial.md)
- [mise security](https://mise.jdx.dev/security.html)
- [libvirt connection URIs](https://libvirt.org/uri.html)
- [libvirt polkit access control](https://libvirt.org/aclpolkit.html)
- [Omarchy development tools](https://omarchy.org/manual/development-tools/)
