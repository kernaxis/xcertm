# Local deployment and recovery

The internal deployment API consumes an already validated `domain.Generation`.
It does not issue certificates, contact ACME/DNS, import user certificates, or
revalidate current lifetime, authority trust, or the desired DNS names. The
lifecycle application owns issuance/renewal policy. The CLI exposes these adapters
through `deploy` and the `issue`/`renew --deploy` option; see the
[command reference](configuration.md).

## Components and API

- `deploy.Session` coordinates one destination and holds its locks until `Close`.
- `filesystem.Open` and `dsm.Open` provide concrete plans, read from the
  destination as it is at each run.
- `state` handles atomic writes, synchronization, snapshots, locks and the
  private deployment receipt. It has no platform-specific knowledge or
  dependency on either adapter.

Given a generation produced by the application, the filesystem API is:

```go
session, err := filesystem.Open(stateRoot, filesystem.Config{
    DestinationID: "web-server",
    Directory: "/etc/example/tls",
})
if err != nil {
    return err
}
defer session.Close()
result, err := session.Deploy(ctx, operationID, generation)
```

For DSM, omit both selectors to create and retain a dedicated entry:

```go
session, err := dsm.Open(stateRoot, dsm.Config{
    DestinationID: "nas-main",
})
```

Alternatively select an existing certificate ID or `UseDefault`, exclusively:

```go
session, err := dsm.Open(stateRoot, dsm.Config{
    DestinationID: "nas-main",
    UseDefault: true,
})
```

`Deploy` requires a non-blank operation ID and brings the destination to the
given generation. It is convergent: every run re-renders the files from the
stored generation, writes only the files whose content differs, and activates
only the services that need it (see [Persistence](#persistence-and-recovery)).
Rerunning `Deploy` is the recovery procedure after any interruption or failure;
there is no separate replay step and no staged copy of the material. A run that
writes nothing and activates nothing returns `Unchanged`. `Completed` is true
once every file is published and every service callback has succeeded or has
no callback. Errors return the latest receipt.

Reusing a generation ID with different material, or an operation ID with a
different generation, is rejected. A destination belongs to one managed
certificate.

`Republish` is `Deploy` with `--force`: it overwrites files changed by another
writer, adopts existing files at paths never published by XCertM, and
reactivates every service. Identical files are still not rewritten. It never
bypasses path, binding or private-key permission checks.

One session is used serially. Separate destinations can have independent results
and sessions; resources that overlap are serialized. There is no transaction
across destinations. A failed deployment never requests a new certificate.

## Filesystem target

The destination directory must already exist. Output defaults are `privkey.pem`
(unencrypted PKCS#8 PEM) and `fullchain.pem` (leaf followed by the supplied chain).
Names can be configured as distinct direct child filenames; reserved `.xcertm*`
names and path traversal are rejected. New files have mode `0600` and the
executing user's UID/GID; existing files keep their mode and owner. A first
deployment refuses existing output files XCertM never published; `--force` can
adopt them. A file whose content changed since XCertM last published it is
refused with the list of changed files, unless forced. Mode and owner changes
are accepted, except unsafe private-key permissions. Unrelated files are left
untouched. There is no service activation.

## DSM target

The default local root is `/`; `Config.Root` permits a mounted/test layout.
The process needs permission to update the store, preserve file ownership, and
execute DSM reload profiles; this normally requires root on the NAS.
The archive is `usr/syno/etc/certificate/_archive`. Explicit IDs must already
exist in `INFO` and have a directory. `UseDefault` resolves `DEFAULT` at each
run; a change of the resolved entry is reported in the progress output.

With neither selector, the adapter initializes an automatically managed entry
under the session's archive/destination locks before read-only file planning.
Like `mktemp -d _archive/XXXXXX`, it reserves a private directory with an exclusive
mkdir and six random alphanumeric characters. It uses Go's cryptographic random
source and filesystem calls, without an external `mktemp` dependency.

Before publishing the new `INFO` entry, a private `dsm-entry.json` record retains
the ID, directory identities, initial operation/generation fingerprint, and exact
before/after index images. The new entry has `user_deletable: true`, an empty
service list, and description `XCertM: <certificate-id> (<destination-id>)`.
Unknown metadata and all existing entries are preserved; `INFO` ownership and
permissions are preserved during atomic replacement. `DEFAULT` is not modified.

The `.xcertm-dsm-create` marker identifies the owning destination/store during
incomplete registration. Other selectors/stores cannot bypass it. Retrying
accepts only the recorded old or new `INFO` image with the original metadata;
unrelated changes stop it. Once registered, the mapping is retained and
future generations reuse the ID. Removing its directory/index entry or losing
the mapping is an error, not a request to allocate a new ID.

Registration precedes certificate files, so an interruption can leave an empty
unassigned entry until deployment resumes. A crash before the mapping is saved
can leave an unregistered empty directory; it is retained and never adopted as
another certificate. Resume initial preparation with `Deploy` and the original
operation/generation, until a first deployment is recorded. No certificate
generation or key is discarded to recover this metadata step. Until then, files
found in the new entry directory are refused as untracked.

The adapter updates `privkey.pem`, `cert.pem`, `chain.pem`, and `fullchain.pem`
in the archive entry and each service currently assigned in `INFO`. With no
chain, the managed `chain.pem` is removed. It preserves existing UID/GID and
permissions, including modes DSM sets itself (such as `0400`); new files are
`0600`. Unsafe private-key permissions are refused
(including world access, execute bits, or group write). An existing `0640`
service key keeps its owner/group and read permission. Updating an existing
entry leaves `INFO`, descriptions, unknown metadata, `DEFAULT` and assignments
unchanged. Automatic registration adds only the new entry to `INFO`.

Service certificate directories are resolved in this order:

1. `usr/local/etc/certificate/<subscriber>/<service>`
2. `usr/syno/etc/certificate/<subscriber>/<service>`

Services are identified by `subscriber/service` and read from `INFO` at each
run; DSM's ordering is not significant. Services added or removed since the
last deployment are reported; a removed service's files are left in place.
DSM rewrites its own certificate files, so existing files are adopted and a
file whose content changed since the last publication is overwritten with a
warning listing it. All certificate files are published before activation
begins, and each callback result is checkpointed.

For package services (`isPkg` in DSM `INFO`), XCertM first reads
`/var/packages/<subscriber>/conf/resource`. If the certificate service is
registered in `certificate-config` and `tls-profile` declares a matching TLS
service, its `reloader-relpath` is called without arguments. A sole TLS profile
can also be selected when the certificate and TLS service names differ. Multiple
profiles without a unique exact match are reported as ambiguous, not guessed.
The `owner` field denotes certificate file ownership; it is not used as a
package or systemd unit name.

When no TLS profile is declared, `certificate-config.reloader-relpath`, if
present, is used with the certificate service argument, as for the historical
certificate hook. It is not followed by legacy callbacks. No extra flags or
systemd units are guessed for native executables.

The reloader must resolve to a regular executable inside the package's resolved
`target` directory. DSM's package-target symlinks are supported, but path
traversal and executable symlinks escaping that target are rejected. A declared
TLS reloader replaces the historical hooks; it is not followed by them. This
avoids calling a package-starting certificate hook before a native TLS reloader
that already handles an inactive service with `try-restart`.

If there is no declared package reloader, the legacy
activation path remains available: search `usr/libexec/certificate.d`,
`usr/local/libexec/certificate.d`, `usr/syno/share/certificate.d`, then
`usr/local/share/certificate.d`, and call the first subscriber script with the
service argument. If present, additionally call
`usr/libexec/security-profile/tls-profile/<subscriber>.sh` without arguments;
`system/default` uses `dsm.sh`. Malformed, ambiguous or unavailable declared TLS
reloaders produce an error without falling back to the legacy hooks. The same
validation applies to declared certificate reloaders.

If a package explicitly registers the certificate service but declares no
reloader and no legacy callback is found, publication completes with
`activation=not-available`. This records that no callback was executed; it makes
no claim about whether a reload is required or how the process reads its files.
Missing package metadata, an unregistered service or a broken declared callback
remains `unavailable`, rather than being mistaken for an intentional absence.

Programs are invoked directly without shell interpolation, with a 30-second
context timeout per service. Raw script output is discarded because it can
contain sensitive data. A failure reports the script path, the service identity,
the exit status, terminating signal or 30-second timeout, and the elapsed time.
Arbitrary user hooks are not supported.

An execution error or unavailable callback is recorded for that service and does
not block callbacks for the other services. The command still exits nonzero.
Unsafe permissions, damaged state and cancellation stop processing. A service's
files are checked just before its callback, so a hook that changed another
service's material stops that service's activation instead of activating it on
files XCertM did not publish.

`deploy`, `show` and their JSON output distinguish `files_published` from
`activation`: `pending`, `callback-succeeded`, `callback-failed`, `unavailable`,
or `not-available` (publication complete, no callback available). A failed
callback also records its cause (exit status, signal or timeout, and duration),
never its output.
A successful callback is not proof that a process is active or serves this
certificate. XCertM delegates reload behavior to DSM; legacy scripts can still
start services according to the vendor's implementation. It does not infer unit
names, repair packages, reset failed units or classify a package as unused.

A service is activated when the generation changed, one of its files was
rewritten, its last callback did not succeed, it is newly assigned, or the run
is forced. A rerun therefore retries only failed callbacks, without another ACME
request. A callback can repeat if interrupted after success but before its
checkpoint. With no assigned services, only the archive is published.

DSM uses `.xcertm.lock` in the certificate archive to serialize XCertM
processes across destinations and stores. Two destinations that publish to the
same files are not detected: configure each file set once.
The lock coordinates only XCertM;
DSM and other certificate tools do not participate in this advisory lock.
Avoid concurrent certificate changes by those tools. Changing assignments
and remote DSM APIs are outside this implementation.
Use only one XCertM binary version at a time during an upgrade.

## Persistence and recovery

The state root must have an existing parent; it and its state subdirectories
must be owned by the executing user with mode `0700`. Its private versioned JSON
is operational state, separate from user YAML configuration. Each stable
destination ID maps to its own `deployments/<SHA-256-of-ID>` directory, with:

- `receipt.json` (`0600`): what the destination cannot show by itself: the
  binding, the published generation and its material fingerprint, the SHA-256
  of each file written, and each service's latest activation result.
- `dsm-entry.json`: the automatic DSM entry mapping, when used.
- `.lock`: a retained destination lock file.

The receipt is not a write-ahead journal and holds no key material. A run
proceeds as follows, under the resource and destination locks:

1. Check the binding against the receipt and plan the current destination.
2. Preflight every file before the first write: refuse unsafe private-key
   permissions, untracked files and (filesystem) changed content.
3. Record the files about to be written and the services to activate.
4. Write each differing file atomically, then record the publication.
5. Run each pending callback, recording its result.

An interruption at any point is repaired by rerunning: files already written are
identical and skipped, and the recorded pending services are activated. Digests
being written by an interrupted run are recorded, so a crash midway is never
mistaken for a change by another writer. There is no rollback.

Drift is judged on content only, against the digest recorded when XCertM last
wrote the file. A drift report lists every affected file; digests are not
reported.

Upgrading from a version that used deployment journals: the first run renames
`current.json` to `legacy-journal.json` (kept for diagnosis, never read again),
removes this destination's entry from the resource's `.xcertm-pending` registry,
adopts the existing files and reactivates every service once. Staged
`operation-*` directories left by those versions contain private keys and are
not removed automatically. An unknown receipt version is an error.

Generations are not automatically pruned. Changing a destination's directory,
selector, or filename layout is rejected when an existing receipt uses another
binding; migration is not implemented.

## Guarantees and limits

Local deployment currently supports Linux filesystems with working file/directory
synchronization, atomic single-file rename, ownership, and advisory `flock`.
Other platforms can build the CLI, but deployment reports unsupported capability.
Existing symlinks, non-regular output files, and symlinked parent directories
are rejected. Files/directories with extended attributes, ACLs, or security labels
are refused because this implementation cannot preserve them. It does not
silently replace them with different access-control metadata.

Each output file is prepared completely before replacement and synchronized;
a file whose content is already the desired one is left untouched. Multiple
files are never claimed to switch atomically together. A concurrent reader or interrupted
operation can observe mixed generations. Readers need their own coordination.
Filesystem success does not prove that a TLS endpoint serves the certificate.

Locks coordinate participating programs only. These checks require controlled
directories and are not an atomic compare-and-swap against an uncoordinated or
hostile writer. Power-loss durability depends on the filesystem/storage honoring
synchronization. Unsupported synchronization fails explicitly.

## Validation status

Tests use real local files and private temporary directories, failure injection
at every file and activation boundary followed by a converging rerun, a
subprocess exiting without cleanup, and simulated DSM scripts. They cover
per-destination partial results, reordered `INFO` services, modes changed by
DSM, added and removed services, drift on both targets, legacy journal and
registry retirement, preserved permissions, missing scripts and selective
activation retries. No test accesses a real NAS.
Automatic-entry tests cover six-character IDs, metadata/default preservation,
generation reuse, assignment updates, every registration boundary, index/directory
conflicts, generation pinning and subprocess termination during registration.

Hardware/version compatibility, actual script idempotence, PKCS#8 acceptance,
and filesystem durability still require validation on the intended DSM versions
before claiming production compatibility.
