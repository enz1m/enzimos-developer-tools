# Developer setup API

System bus name/interface `org.enzimos.Developer1`, object
`/org/enzimos/Developer1`. Every successful reply is one JSON string. Refusals use
`org.enzimos.Developer1.Refused` with a stable short code; a transport failure
means the outcome may be unknown. There is no fire-and-forget mutation method.

| Method | Input | Result |
| --- | --- | --- |
| GetCapabilities | none | Schema, profile labels/packages, operation availability |
| Query | none | Caller-owned profile enrollment, installed versions, extension availability/compatibility |
| Review | JSON string | Installation plan and SHA256, advisory free space |
| Start | JSON string | Installation job |
| ReviewRemoval | JSON string | Removal plan and SHA256 |
| Remove | JSON string | Removal job |
| Status | JSON string | Caller-owned job state/result |
| Cancel | JSON string | Cancellation before commit |

Review and ReviewRemoval take `{schema:1,profiles:[...]}`. Fixed profile names:
`build`, `runtimes`, `containers`, `virtualization`. Empty, duplicate and unknown
selections are refused. The review shows every affected explicit package,
preserved tools, dependency/download counts and data-preservation properties.

### Disk use (read-only)

The installation plan carries `download_bytes` (sum of the manifest `bytes` of
`transaction_packages`) and, additively:

- `installed_bytes`: the exact total of each transaction package's `.PKGINFO`
  `size`, or `null`.
- `installed_bytes_known`: `true` only when every transaction package archive
  is present in the directory the install would use (shipped extension packages,
  otherwise the current manifest's download cache), passes the same size,
  SHA256 and signature-hash checks the install path applies, is a
  `.pkg.tar.zst`, and its `.PKGINFO` (read from a bounded decompressed prefix,
  never extracted) names that row's package and version with exactly one
  decimal `size`. Otherwise `installed_bytes` is `null`. It is never estimated.
  An empty transaction reports `0`/`true`.

Both fields are covered by `plan_sha256`, so a cache that is completed, emptied
or changed between Review and Start makes Start refuse `review-stale`; review
again. The extension manifest format is unchanged.

Every review reply (Review, ReviewDownload, ReviewRemoval) also has a top-level
`disk` object beside `plan`, outside `plan_sha256`:

```json
{"plan_sha256": "...", "plan": {...}, "disk": {"free_bytes": 12345, "cache_free_bytes": 12345}}
```

`free_bytes` is the space available to unprivileged writers (`f_bavail *
f_frsize`) on the filesystem holding `/usr`; `cache_free_bytes` is the same for
the download cache filesystem (its nearest existing directory). Each is `null`
if it cannot be read; on one shared filesystem the two values match. The values
are advisory: free space changes constantly, Start never compares them, and
Download still enforces its own free-space floor (`download-free-space-floor`).
Installation does not refuse on free space; Settings compares `installed_bytes`
with `free_bytes` for its warning.

Start and Remove take the same fields:

```json
{
  "schema": 1,
  "profiles": ["containers"],
  "plan_sha256": "64 lowercase hexadecimal characters from the review",
  "request_id": "32 lowercase hexadecimal characters",
  "allow_interaction": true,
  "valid_for_ms": 150000
}
```

`valid_for_ms` is an integer from 1000 to 150000. The server binds its monotonic
precommit deadline at request arrival. An authorization that completes too late,
a disconnected caller, changed session or stale review cannot commit. UID/session
are derived from the unique bus sender and logind. They are never accepted in the
request. Ordinary local active/unlocked graphical sessions are required.

Use a dedicated transaction connection and retain it through the commit boundary.
Close that connection when cancelling a frontend operation; do not allow a late
response on a shared long-lived Settings connection to trigger work. Explicit
Cancel is also supported. Status/Cancel take `{schema:1,job:"32hex"}`. A different
account cannot inspect or cancel a job.

The polkit actions are `org.enzimos.developer.install` and
`org.enzimos.developer.remove`; both require fresh administrator authentication
for an active session. Noninteractive calls may be denied. No root account,
user-supplied executable or package URL/path becomes an authorization subject.

Jobs transition through queued → validating → committing → configuring →
completed. Before commit they may become cancelled/failed. After an interrupted
commit they become uncertain, with no automatic retry/replay. Status reconciliation
also reports abandoned workers and previous-boot jobs. Repeating an identical
request ID returns its existing job; conflicting intent is refused. Starting a job
settles previous-boot jobs the same way and keeps only the 64 newest finished
records.

Removal keeps pre-existing packages, upgraded tools, tools required by another
retained profile/account, package dependencies, subordinate IDs and all personal
files. A dependency refusal keeps the packages and reports that reason in the
review. It does not silently recurse through package dependencies. Running
containers/VMs are not stopped; the user should stop them before removing their
tools. No user-data cleanup API is exposed.

The idle D-Bus broker exits after 60 seconds without calls. Transaction workers are
fixed systemd units with bounded memory/tasks/time and low CPU/IO priority. The
service shares the native OS operation lock for installation/removal, so those
mutations do not race update/recovery/storage operations.

## Download-only cache acquisition

Schema2 descriptors bind official frozen archive URLs, package/signature sizes and
hashes. ReviewDownload and Download use the same request shape and live caller
checks, with the separate org.enzimos.developer.download polkit action. Status
reports a downloading state and byte progress. Closing the transaction connection
or Cancel stops cache acquisition. Partial files are removed, verified files stay
for retries; caches for other extension manifests are removed when a download starts. Downloading does not hold the OS mutation lock or change packages.
Installation always needs a separate fresh Review/Start after downloading.

## Explicit project opening

`enzimos-open-project DIRECTORY` runs as an ordinary user and uses the separate
GIO association `application/x-enzimos-project`. It resolves an existing directory
and passes it as a file to the chosen application's GIO launch. It never
changes the `inode/directory` association, trusts project config, starts tasks,
interprets shell commands or downloads an editor. JSON statuses are `launched`,
`no-project-handler`, `handler-does-not-accept-files`, `invalid-directory` and
`launch-failed`; an absent handler exits3, other refusal exits2. Settings can select
an installed Development application supporting files using
`Gio.AppInfo.set_as_default_for_type("application/x-enzimos-project")`. This explicit
user association may refer to a user-installed desktop entry; it is not a Root
privileged launcher. Files should show this action only on explicit user request
and handle absent helper/association without changing normal folder navigation.
