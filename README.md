# enzimOS Developer Tools

Developer Tools installs optional development software on enzimOS. Choose
a profile for everyday build tools, language runtimes, rootless containers or
local virtual machines.

| Profile | Includes |
| --- | --- |
| `build` | Git, the base development tools, CMake, Ninja, Meson and pkgconf |
| `runtimes` | mise for managing language versions |
| `containers` | Podman, Buildah and Skopeo with rootless networking and storage tools |
| `virtualization` | QEMU, libvirt, UEFI firmware and a software TPM |

## Review and install a profile

On an installed enzimOS system, query the available profiles and review the
packages before authorizing an installation.

```sh
enzimos-developer capabilities
enzimos-developer review containers
enzimos-developer install --allow-interaction containers
```

The service checks the plan against the OS release and verifies distribution
signatures before installation. A change in the available packages or the
current enrollment requires a fresh review. The CLI can also review and stage
downloads separately. See the [D-Bus API](docs/API.md) for the full workflow.

Rootless containers get distinct subordinate UID and GID ranges. Virtual
machines use libvirt's user session. Removing a profile preserves pre-existing
tools, packages still needed by another profile, and personal data such as
projects, container images and VM disks. Stop running containers and VMs before
removing their tools.

## Open a project

```sh
enzimos-open-project /path/to/project
```

The opener hands the folder to your chosen project editor using the GIO
association `application/x-enzimos-project`. This association is separate from
ordinary folder navigation. The opener passes the folder directly as a file
argument. Trusting the project's configuration or running its tasks is an
explicit decision in the selected editor or runtime. A missing association
returns `no-project-handler` with exit code 3.

## Build and test

Requires Linux, Rust 1.95 or newer, and the GLib/GIO development libraries.

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked
cargo fmt --check
```

The crate builds the two CLIs, the on-demand system D-Bus service
`enzimos-developer-service` and the transaction worker
`enzimos-developer-worker`. Tests simulate package and account changes.
Use a disposable enzimOS guest to check installed authorization and package
transactions. [Architecture](docs/ARCHITECTURE.md)

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).

## License

[MIT](LICENSE)
