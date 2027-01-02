# UnicornOS Task Manager

The Task Manager is a read-only diagnostic application. It checks the
canonical UniKern WASM artifact and its release metadata, then connects to the
same-origin UniKern SharedWorker as a protocol-v1 observer. It requests live
snapshots and subscribes to events. It does not instantiate a private kernel
or send mutating messages.

The live view reports modules, states, crashes and capabilities, IPC
counters, the sequenced event ring and its truncation marker, and connected
principals. Principals are only same-origin unauthenticated clients reported
by the host. Their IDs and roles are not verified user, bot or agent
identities.

If no SharedWorker host is available, or its latest snapshot is stale, the
page clearly falls back to artifact-only checks and behavioural health is
unknown or warning, never healthy. A live snapshot is a host self-report. It
does not prove the browser, server, host operating system or kernel host is
trustworthy.

## Run locally

Serve this directory at `/task-manager/` on the same origin as the UniKern
host worker at `/kernel-host.js`. The host worker and its protocol module,
kernel artifact and module files must be installed at the paths expected by
the UniKern web release. Copy the compiled UniKern artifact into this
directory with the canonical name and its release manifest for the Task
Manager's independent artifact checks. If available, also copy the bundle
archive named by `bundle.name` and module manifests at their listed paths:

```bash
cp /path/to/unikern.wasm /path/to/unikern-release-manifest.json task-manager/
python3 -m http.server 8081
```

Open <http://localhost:8081/task-manager/>. The host is addressed as a
SharedWorker named `unikern-kernel-host` using protocol version 1. If the
host is not installed or SharedWorker is unavailable, the application does
not start a substitute kernel and shows artifact-only results.

## Release manifest

`kernel-manifest.json` pins UniKern 0.7.0, ABI 4, the expected SHA-256,
expected modules and bootloader artifact name. The pinned WASM SHA-256 is
`0f71eef407003102cab8945137f3aaa763fc6bcf31ef206edbf4d226c497260b`.
`unikern-release-manifest.json` is the release's v1 content manifest. Keep it
beside `unikern.wasm`:

```bash
sha256sum unikern.wasm
```

The Task Manager checks the release manifest schema, version and ABI against
the pin, the canonical artifact name, the exact WASM bytes, and the
manifest's module and bundle hash bindings. It checks module manifest files
and the web bundle archive when available alongside the Task Manager. It
compiles the WASM to inspect imports and exports, but does not instantiate it.
It does not unpack the web bundle archive or independently authenticate
release metadata.

UniKern 0.7.0's interrupts, PIT timer and round-robin scheduler foundations
have UniKern-side QEMU CI evidence on a single core. This is not a Task Manager
verification: it observes the browser host and does not verify native
scheduling, SMP or crypto. SMP, crypto boundaries and anti-automation remain
decision records only, not implemented or verified capabilities.

Future desktop UI direction: place the status pill on the left and window
controls on the right, ordered green for restore/snap, yellow for minimise and
red for close. This is a documentation note, not an implemented UI change.

Verdict rules:

- Missing required exports or unexpected imports: compromised.
- Pinned hash, release-manifest metadata, artifact name, or available bundle
  hash mismatch: compromised.
- A malformed or internally inconsistent release manifest: compromised.
- Missing release manifest: unsigned and warning. A valid manifest with no
  verified provenance: unknown and warning. Neither can produce a healthy
  attestation verdict.
- An externally verified attestation would be a separate `attested` state,
  but this browser implementation does not produce that state.
- A live snapshot reporting an unexpected ABI, version or boot state lowers
  behavioural health. Snapshot data is self-reported by the host.
- Missing or stale live snapshot: behavioural health is unknown or warning,
  never healthy; artifact and release checks remain separate.
- Truncated live event log: warning with the oldest retained sequence.

## Trust boundary

The Task Manager checks artifact content consistency, not provenance
authenticity. It does not verify GitHub's attestation signature, certificate
chain, repository identity or workflow identity. The release manifest is
served from the same origin and is not an independent trust anchor.

Live states, counters, events and principals are host self-reports. The
observer role is fixed by the host protocol, but same-origin scripts are not
authenticated and protocol enforcement is not cryptographic isolation. Use
a trusted GitHub attestation verifier separately before claiming that
GitHub produced the manifest and artifacts. The browser cannot prove the
browser, web server, host operating system or SharedWorker is trustworthy,
and a compromised host can alter the page, its checks and its snapshot
reports.

The Task Manager has no stop, lock or repair actions. Those belong to a
future authenticated and authorised control or recovery service with user
confirmation and an audit log.
