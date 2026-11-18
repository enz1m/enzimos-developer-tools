// SPDX-License-Identifier: MIT
//! Admission of OS-cohort-bound signed developer package extensions.
use crate::{
    Result,
    planner::{Packages, hex, package_state},
    profiles::{self, PROFILES},
    refused, transport,
};
use enzimos_platform::json::{DecodeFailure, decode_classified};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub const MAX_MANIFEST: u64 = 1024 * 1024;

pub fn filename(name: &str) -> bool {
    let stem = name
        .strip_suffix(".pkg.tar.zst")
        .or_else(|| name.strip_suffix(".pkg.tar.xz"));
    stem.is_some_and(|s| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 256
            && b[0].is_ascii_alphanumeric()
            && b[1..]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"._+:-".contains(c))
    })
}

fn open_regular(path: &Path, owner: u32, limit: u64) -> Result<(File, fs::Metadata)> {
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let m = fs::symlink_metadata(parent).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                refused("bundle-file-missing")
            } else {
                refused("bundle-parent-unsafe")
            }
        })?;
        if !m.is_dir() || (m.uid() != 0 && m.uid() != owner) || m.mode() & 0o022 != 0 {
            return Err(refused("bundle-parent-unsafe"));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                refused("bundle-file-missing")
            } else {
                refused("bundle-file-unsafe")
            }
        })?;
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o022 != 0 || m.len() == 0 || m.len() > limit
    {
        return Err(refused("bundle-file-unsafe"));
    }
    Ok((file, m))
}

fn unchanged(before: &fs::Metadata, file: &File) -> Result<()> {
    if enzimos_platform::files::identity(before)
        != enzimos_platform::files::identity(&file.metadata()?)
    {
        return Err(refused("bundle-file-changed"));
    }
    Ok(())
}

pub fn read_regular(path: &Path, owner: u32, limit: u64) -> Result<Vec<u8>> {
    let (file, before) = open_regular(path, owner, limit)?;
    let mut data = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 != before.len() {
        return Err(refused("bundle-file-changed"));
    }
    unchanged(&before, &file)?;
    Ok(data)
}

pub fn file_digest(path: &Path, owner: u32, limit: u64) -> Result<(u64, String)> {
    let (file, before) = open_regular(path, owner, limit)?;
    digest_open(&file, &before, limit)
}

fn digest_open(mut file: &File, before: &fs::Metadata, limit: u64) -> Result<(u64, String)> {
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut chunk = vec![0u8; 1024 * 1024];
    loop {
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        if size > limit {
            return Err(refused("bundle-file-bound"));
        }
        digest.update(&chunk[..count]);
    }
    if size != before.len() {
        return Err(refused("bundle-file-changed"));
    }
    unchanged(before, file)?;
    Ok((size, format!("{:x}", digest.finalize())))
}

pub fn rows(manifest: &Value) -> BTreeMap<String, Value> {
    manifest["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| (r["name"].as_str().unwrap_or_default().to_owned(), r.clone()))
        .collect()
}

pub fn decode_manifest(data: &[u8]) -> Result<Value> {
    if data.is_empty() || data.len() as u64 > MAX_MANIFEST {
        return Err(refused("bundle-manifest-bound"));
    }
    let value = decode_classified(data, MAX_MANIFEST as usize).map_err(|e| match e {
        DecodeFailure::Duplicate => refused("bundle-duplicate-field"),
        _ => refused("bundle-manifest-invalid"),
    })?;
    let fields = [
        "schema",
        "kind",
        "id",
        "base_packages",
        "packages",
        "profiles",
        "closures",
        "release_authorized",
    ];
    let object = value
        .as_object()
        .filter(|o| o.len() == fields.len() && fields.iter().all(|f| o.contains_key(*f)))
        .ok_or_else(|| refused("bundle-manifest-fields"))?;
    let schema = object["schema"]
        .as_u64()
        .filter(|s| object["schema"].is_u64() && [1, 2].contains(s));
    if schema.is_none()
        || object["kind"] != "enzimos-developer-extension"
        || !object["release_authorized"].is_boolean()
    {
        return Err(refused("bundle-manifest-version"));
    }
    let schema = schema.unwrap();
    let id = object["id"].as_str().unwrap_or_default();
    let id_ok = !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && !id.as_bytes()[0].is_ascii_uppercase()
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    if !id_ok {
        return Err(refused("bundle-id"));
    }
    let base = package_state(&object["base_packages"])?;
    if !["filesystem", "glibc", "pacman", "systemd"]
        .iter()
        .all(|p| base.contains_key(*p))
    {
        return Err(refused("bundle-base-incomplete"));
    }
    let expected = PROFILES
        .iter()
        .map(|p| {
            let mut packages = p.packages.to_vec();
            packages.sort();
            (p.name.to_owned(), json!(packages))
        })
        .collect::<serde_json::Map<_, _>>();
    if object["profiles"] != Value::Object(expected) {
        return Err(refused("bundle-profiles"));
    }
    let packages = object["packages"]
        .as_array()
        .filter(|p| !p.is_empty() && p.len() <= 768)
        .ok_or_else(|| refused("bundle-package-bound"))?;
    let mut seen = BTreeSet::new();
    for row in packages {
        let mut fields = vec![
            "name",
            "version",
            "filename",
            "bytes",
            "sha256",
            "signature_sha256",
        ];
        if schema == 2 {
            fields.extend(["url", "signature_bytes"]);
        }
        let row = row
            .as_object()
            .filter(|r| r.len() == fields.len() && fields.iter().all(|f| r.contains_key(*f)))
            .ok_or_else(|| refused("bundle-package-fields"))?;
        let name = row["name"].as_str().unwrap_or_default();
        package_state(&json!({name: row["version"]}))?;
        if !seen.insert(name.to_owned()) {
            return Err(refused("bundle-package-duplicate"));
        }
        let file = row["filename"].as_str().unwrap_or_default();
        if !filename(file) {
            return Err(refused("bundle-package-path"));
        }
        let bytes_ok = row["bytes"]
            .as_u64()
            .is_some_and(|b| row["bytes"].is_u64() && (1..=1024 * 1024 * 1024).contains(&b));
        if !bytes_ok
            || !["sha256", "signature_sha256"]
                .iter()
                .all(|k| row[*k].as_str().is_some_and(|d| hex(d, 64)))
        {
            return Err(refused("bundle-package-digest"));
        }
        if schema == 2 {
            let url = row["url"].as_str().unwrap_or_default();
            transport::source(url)?;
            let sig_ok = row["signature_bytes"]
                .as_u64()
                .is_some_and(|b| row["signature_bytes"].is_u64() && (1..=1024 * 1024).contains(&b));
            if url.rsplit('/').next() != Some(file) || !sig_ok {
                return Err(refused("bundle-package-source"));
            }
        }
    }
    if !profiles::all_packages().iter().all(|p| seen.contains(*p)) {
        return Err(refused("bundle-profile-incomplete"));
    }
    let closures = object["closures"]
        .as_object()
        .filter(|c| c.len() == PROFILES.len())
        .ok_or_else(|| refused("bundle-profile-closures"))?;
    for profile in &PROFILES {
        let list = closures
            .get(profile.name)
            .and_then(Value::as_array)
            .ok_or_else(|| refused("bundle-profile-closures"))?;
        let names = list
            .iter()
            .map(|v| v.as_str().filter(|n| seen.contains(*n)))
            .collect::<Option<BTreeSet<_>>>();
        let valid = list.len() <= 768
            && names.as_ref().is_some_and(|n| {
                n.len() == list.len() && profile.packages.iter().all(|p| n.contains(p))
            });
        if !valid {
            return Err(refused("bundle-profile-closures"));
        }
    }
    Ok(value)
}

pub fn compatible(manifest: &Value, installed: &Packages) -> Result<()> {
    let base = manifest["base_packages"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    if base
        .iter()
        .any(|(name, version)| installed.get(name).map(String::as_str) != version.as_str())
    {
        return Err(refused("extension-needs-compatible-os-update"));
    }
    for (name, row) in rows(manifest) {
        if installed
            .get(&name)
            .is_some_and(|v| Some(v.as_str()) != row["version"].as_str())
        {
            return Err(refused("extension-installed-package-version-changed"));
        }
    }
    Ok(())
}

fn selected<'a>(
    rows: &'a BTreeMap<String, Value>,
    names: Option<&[String]>,
) -> Result<Vec<(&'a String, &'a Value)>> {
    if let Some(names) = names {
        let unique = names.iter().collect::<BTreeSet<_>>();
        if unique.len() != names.len() || names.iter().any(|n| !rows.contains_key(n)) {
            return Err(refused("bundle-package-selection"));
        }
    }
    Ok(rows
        .iter()
        .filter(|(name, _)| names.is_none_or(|n| n.contains(name)))
        .collect())
}

/// Hash one package archive and its detached signature against its manifest
/// row; the archive stays open so later reads see exactly the verified bytes.
fn verify_package(row: &Value, directory: &Path, owner: u32) -> Result<(File, fs::Metadata)> {
    let file = row["filename"].as_str().unwrap_or_default();
    let bytes = row["bytes"].as_u64().unwrap_or(0);
    let (archive, before) = open_regular(&directory.join(file), owner, bytes)?;
    let (size, digest) = digest_open(&archive, &before, bytes)?;
    if size != bytes || row["sha256"] != digest.as_str() {
        return Err(refused("bundle-package-hash"));
    }
    let signature = read_regular(&directory.join(format!("{file}.sig")), owner, 1024 * 1024)?;
    if row["signature_sha256"] != enzimos_platform::json::sha256(&signature).as_str() {
        return Err(refused("bundle-signature-hash"));
    }
    Ok((archive, before))
}

/// Hash each selected package and its detached signature against the manifest.
pub fn verify_files(
    manifest: &Value,
    directory: &Path,
    owner: u32,
    names: Option<&[String]>,
) -> Result<()> {
    let rows = rows(manifest);
    for (_, row) in selected(&rows, names)? {
        verify_package(row, directory, owner)?;
    }
    Ok(())
}

const PKGINFO_ENTRIES: usize = 16;
const PKGINFO_SCAN: u64 = 64 * 1024 * 1024;
const PKGINFO_MAX: u64 = 256 * 1024;

/// The `size` (installed bytes) a verified zstd package archive declares in its
/// .PKGINFO, read from a bounded decompressed prefix without extraction. The
/// metadata must name the manifest row's package and version.
fn pkginfo_size(file: &File, row: &Value) -> Result<u64> {
    let unavailable = || refused("package-installed-size-unavailable");
    if !row["filename"]
        .as_str()
        .is_some_and(|f| f.ends_with(".pkg.tar.zst"))
    {
        return Err(unavailable());
    }
    let mut reader = file;
    std::io::Seek::rewind(&mut reader).map_err(|_| unavailable())?;
    let decoder = zstd::stream::read::Decoder::new(reader).map_err(|_| unavailable())?;
    let mut archive = tar::Archive::new(decoder.take(PKGINFO_SCAN));
    for item in archive
        .entries()
        .map_err(|_| unavailable())?
        .take(PKGINFO_ENTRIES)
    {
        let mut item = item.map_err(|_| unavailable())?;
        let path = item.path().map_err(|_| unavailable())?;
        let mut parts = path
            .components()
            .filter(|c| !matches!(c, std::path::Component::CurDir));
        if parts.next() != Some(std::path::Component::Normal(".PKGINFO".as_ref()))
            || parts.next().is_some()
        {
            continue;
        }
        if !item.header().entry_type().is_file() || item.size() > PKGINFO_MAX {
            return Err(unavailable());
        }
        let mut body = String::new();
        (&mut item)
            .take(PKGINFO_MAX)
            .read_to_string(&mut body)
            .map_err(|_| unavailable())?;
        let identity =
            enzimos_policy::package_archive::metadata(&body).map_err(|_| unavailable())?;
        if identity["name"] != row["name"] || identity["version"] != row["version"] {
            return Err(unavailable());
        }
        let sizes = body
            .lines()
            .filter_map(|l| l.strip_prefix("size = "))
            .collect::<Vec<_>>();
        return match sizes[..] {
            [size]
                if !size.is_empty()
                    && size.len() <= 20
                    && size.bytes().all(|b| b.is_ascii_digit()) =>
            {
                size.parse().map_err(|_| unavailable())
            }
            _ => Err(unavailable()),
        };
    }
    Err(unavailable())
}

/// The total installed size of the selected packages, only when every archive
/// and signature verifies exactly as the install path requires. Never estimated.
pub fn installed_size(
    manifest: &Value,
    directory: &Path,
    owner: u32,
    names: &[String],
) -> Result<u64> {
    let rows = rows(manifest);
    let mut total = 0u64;
    for (_, row) in selected(&rows, Some(names))? {
        let (archive, before) = verify_package(row, directory, owner)?;
        let size = pkginfo_size(&archive, row)?;
        unchanged(&before, &archive)?;
        total = total
            .checked_add(size)
            .ok_or_else(|| refused("package-installed-size-unavailable"))?;
    }
    Ok(total)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn manifest(schema: u64) -> Value {
        let names = profiles::all_packages()
            .into_iter()
            .chain(["libdep"])
            .collect::<Vec<_>>();
        let packages = names.iter().map(|n| {
            let file = format!("{n}-1-1-x86_64.pkg.tar.zst");
            let mut row = json!({"name": n, "version": "1-1", "filename": file, "bytes": 3, "sha256": "a".repeat(64), "signature_sha256": "b".repeat(64)});
            if schema == 2 {
                row["url"] = json!(format!("https://archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/{file}"));
                row["signature_bytes"] = json!(2);
            }
            row
        }).collect::<Vec<_>>();
        let profiles = PROFILES
            .iter()
            .map(|p| {
                let mut v = p.packages.to_vec();
                v.sort();
                (p.name.to_owned(), json!(v))
            })
            .collect::<serde_json::Map<_, _>>();
        let closures = PROFILES
            .iter()
            .map(|p| {
                let mut v = p.packages.to_vec();
                if p.name == "build" {
                    v.push("libdep");
                }
                (p.name.to_owned(), json!(v))
            })
            .collect::<serde_json::Map<_, _>>();
        json!({"schema": schema, "kind": "enzimos-developer-extension", "id": "dev-2026", "release_authorized": false,
               "base_packages": {"filesystem": "1", "glibc": "1", "pacman": "1", "systemd": "1"},
               "packages": packages, "profiles": profiles, "closures": closures})
    }

    /// A minimal real zstd package archive whose .PKGINFO declares `info`.
    pub(crate) fn package_archive(info: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in [
            (".PKGINFO", info.as_bytes()),
            ("usr/bin/tool", b"binary".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
        }
        zstd::encode_all(builder.into_inner().unwrap().as_slice(), 3).unwrap()
    }

    pub(crate) fn pkginfo(name: &str, size: u64) -> String {
        format!("pkgname = {name}\npkgver = 1-1\narch = x86_64\nsize = {size}\n")
    }

    /// Write `name`'s archive and signature into `directory`, binding them in the manifest.
    pub(crate) fn place(manifest: &mut Value, directory: &Path, name: &str, archive: &[u8]) {
        let row = manifest["packages"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["name"] == name)
            .unwrap();
        let file = row["filename"].as_str().unwrap().to_owned();
        fs::write(directory.join(&file), archive).unwrap();
        fs::write(directory.join(format!("{file}.sig")), b"sg").unwrap();
        row["bytes"] = json!(archive.len());
        row["sha256"] = json!(enzimos_platform::json::sha256(archive));
        row["signature_sha256"] = json!(enzimos_platform::json::sha256(b"sg"));
    }

    #[test]
    fn installed_size_needs_every_verified_archive_and_exact_metadata() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::storage::tests::private_dir();
        let cache = dir.path().join("cache");
        fs::create_dir(&cache).unwrap();
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
        let owner = crate::storage::tests::uid();
        let mut m = manifest(1);
        place(
            &mut m,
            &cache,
            "git",
            &package_archive(&pkginfo("git", 1000)),
        );
        place(
            &mut m,
            &cache,
            "cmake",
            &package_archive(&pkginfo("cmake", 234)),
        );
        let names = ["cmake".to_owned(), "git".to_owned()];
        assert_eq!(installed_size(&m, &cache, owner, &names).unwrap(), 1234);
        // Absent, tampered, unexpected metadata, ambiguous size: never estimated.
        assert_eq!(
            installed_size(&m, &cache, owner, &["ninja".to_owned()])
                .unwrap_err()
                .0,
            "bundle-file-missing"
        );
        let mut tampered = m.clone();
        tampered["packages"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["name"] == "git")
            .unwrap()["sha256"] = json!("c".repeat(64));
        assert_eq!(
            installed_size(&tampered, &cache, owner, &names)
                .unwrap_err()
                .0,
            "bundle-package-hash"
        );
        for info in [
            pkginfo("cmake", 1),
            "pkgname = git\npkgver = 1-1\narch = x86_64\n".to_owned(),
            format!("{}size = 2\n", pkginfo("git", 1)),
            pkginfo("git", 1).replace("size = 1", "size = -1"),
        ] {
            let mut forged = m.clone();
            place(&mut forged, &cache, "git", &package_archive(&info));
            assert_eq!(
                installed_size(&forged, &cache, owner, &names)
                    .unwrap_err()
                    .0,
                "package-installed-size-unavailable",
                "{info}"
            );
        }
        let mut xz = m.clone();
        let row = xz["packages"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["name"] == "git")
            .unwrap();
        row["filename"] = json!("git-1-1-x86_64.pkg.tar.xz");
        place(
            &mut xz,
            &cache,
            "git",
            &package_archive(&pkginfo("git", 1000)),
        );
        assert_eq!(
            installed_size(&xz, &cache, owner, &names).unwrap_err().0,
            "package-installed-size-unavailable"
        );
    }

    #[test]
    fn forged_profiles_paths_and_sources_refused() {
        let mut m = manifest(1);
        m["profiles"]["build"] = json!(["git"]);
        assert_eq!(
            decode_manifest(m.to_string().as_bytes()).unwrap_err().0,
            "bundle-profiles"
        );
        let mut m = manifest(1);
        m["packages"][0]["filename"] = json!("../evil.pkg.tar.zst");
        assert_eq!(
            decode_manifest(m.to_string().as_bytes()).unwrap_err().0,
            "bundle-package-path"
        );
        let mut m = manifest(2);
        m["packages"][0]["url"] = json!("http://archive.archlinux.org/x.pkg.tar.zst");
        assert!(decode_manifest(m.to_string().as_bytes()).is_err());
        let mut m = manifest(1);
        m["closures"]["build"] = json!(["git"]);
        assert_eq!(
            decode_manifest(m.to_string().as_bytes()).unwrap_err().0,
            "bundle-profile-closures"
        );
        assert_eq!(
            decode_manifest(br#"{"schema":1,"schema":1}"#)
                .unwrap_err()
                .0,
            "bundle-duplicate-field"
        );
    }

    #[test]
    fn base_and_installed_versions_must_match_the_cohort() {
        let m = manifest(1);
        let mut installed: Packages = [
            ("filesystem", "1"),
            ("glibc", "1"),
            ("pacman", "1"),
            ("systemd", "1"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        compatible(&m, &installed).unwrap();
        installed.insert("git".into(), "9-9".into());
        assert_eq!(
            compatible(&m, &installed).unwrap_err().0,
            "extension-installed-package-version-changed"
        );
        installed.insert("glibc".into(), "2".into());
        assert_eq!(
            compatible(&m, &installed).unwrap_err().0,
            "extension-needs-compatible-os-update"
        );
    }
}
