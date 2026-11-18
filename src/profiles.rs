// SPDX-License-Identifier: MIT
//! Optional package groups; no profile starts a network service.
pub struct Profile {
    pub name: &'static str,
    pub label: &'static str,
    pub packages: &'static [&'static str],
    pub user_setup: &'static [&'static str],
}

pub const PROFILES: [Profile; 4] = [
    Profile {
        name: "build",
        label: "Git and build tools",
        packages: &["git", "base-devel", "cmake", "ninja", "meson", "pkgconf"],
        user_setup: &[],
    },
    Profile {
        name: "runtimes",
        label: "Language runtimes",
        packages: &["mise"],
        user_setup: &["explicit-project-trust"],
    },
    Profile {
        name: "containers",
        label: "Rootless containers",
        packages: &["podman", "buildah", "skopeo", "passt", "fuse-overlayfs"],
        user_setup: &["subordinate-ids"],
    },
    Profile {
        name: "virtualization",
        label: "Local virtual machines",
        packages: &["qemu-base", "libvirt", "edk2-ovmf", "swtpm", "passt"],
        user_setup: &["session-libvirt"],
    },
];

pub fn profile(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

pub fn all_packages() -> std::collections::BTreeSet<&'static str> {
    PROFILES
        .iter()
        .flat_map(|p| p.packages.iter().copied())
        .collect()
}
