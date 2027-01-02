# UnicornOS

UnicornOS is a product and open source operating system built around the
[UniKern](https://github.com/Suharda-Silva/unikern) kernel. The long-term
ambition is a credible alternative to Linux and Windows/NT, built to
production standards and showcasing what AI-assisted development can do when
it is held to evidence.

This repository owns the system layer: Task Manager observer, recovery
experience, shell, desktop environment, drivers and host bridge policy,
compatibility layers, installer and integrated releases. The kernel itself
lives in the separate UniKern repository.

## Development transparency

This project is **AI-assisted**. Code, documentation, tests and design work
are generated with AI tools under human direction and review. We do not claim
that the implementation is entirely hand-written.

AI-assisted does not mean unreviewed. Changes must pass CI, security
sensitive components require explicit review, and known limitations are
documented rather than presented as production-ready.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Repository boundary

| UnicornOS owns | UniKern owns |
|---|---|
| Task Manager observer | Portable kernel core |
| Recovery experience | Capability and IPC semantics |
| Shell and desktop | Module lifecycle |
| System services and MCP service | ABI specifications |
| Host bridge policy and drivers | Platform adapters and native ports |
| Compatibility layers | Kernel build artifacts |
| Installer and integrated releases | Release provenance for kernel artifacts |

## Current status: v0.8.0 UniKern pin

The first system component is the read-only Task Manager in
[`task-manager/`](task-manager/). Against the pinned UniKern 0.8.0, ABI 4
artifact, it:

- Loads only the canonical `unikern.wasm` artifact.
- Checks imports and required exports structurally without instantiating the
  artifact.
- Compares the exact WASM bytes against the pinned SHA-256 and the v1
  `unikern-release-manifest.json`, including its version, ABI, artifact name,
  module manifest hashes and bundle inventory. It checks module files and the
  bundle archive when those files are available alongside the Task Manager.
- Connects to the same-origin UniKern SharedWorker host as a protocol-v1
  observer. The page requests snapshots and subscribes to events; it never
  instantiates a private kernel or sends control messages.
- Shows host-reported module states, crash counts and capabilities, the
  sequenced event ring and its truncation marker, IPC counters, and connected
  client principals.
- Reports integrity, structural safety, behavioural health and attestation
  separately. Detected content mismatches and malformed or internally
  inconsistent manifests remain integrity failures.
- Reports attestation as unsigned, mismatched or unknown. The browser Task
  Manager does not verify GitHub provenance, so it never reports an artifact
  as attested or fully verified.

If the live host is missing or its snapshot is stale, the page labels its
results artifact-only and reports behavioural health as unknown or warning.
It never substitutes a private kernel instance. Live snapshot content is a
host self-report, not independently authenticated evidence.

The release manifest is content-checked, not authenticated. Browser code does
not verify GitHub's attestation signature or certificate chain, and metadata
served by the same web origin is not an independent trust anchor. A GitHub
attestation must be verified separately with a trusted verifier before
provenance can be claimed.

The observer connection has no authentication. Principals are same-origin
clients reported by the host, not verified users, bots or agents. Observer
read-only enforcement is protocol policy, not cryptographic isolation. Stop,
lock and repair actions belong to a future authenticated control or recovery
service and are not available in the Task Manager.

UniKern 0.8.0's memory foundations have UniKern-side QEMU CI evidence. This is
not Task Manager verification: it still observes the browser host and does not
verify native memory management, scheduling, SMP or crypto.
SMP, crypto boundaries and anti-automation remain decision records only, not
implemented or verified capabilities.

## Trust boundary

The Task Manager observer is read-only. Repair and rollback belong to a
separate signed recovery authority that requires user confirmation. The
observer may recommend a recovery action; it must not apply one.

In a browser, health checks detect corrupted or unexpected artifacts and
policy violations. They cannot prove the browser, web server or host
operating system is uncompromised. Native attestation requires secure boot,
measured boot and hardware roots of trust where available.

## UniKern integration

UnicornOS consumes pinned UniKern releases rather than copying kernel source.

- Pin UniKern 0.8.0, ABI 4 and SHA-256
  `dd114f37facc02cee6f59cf32d46138af614c9f85715f3ba03cc8d0ea8fcc0a4` in
  `task-manager/kernel-manifest.json`.
- Check v1 release manifest content and hash bindings. This does not verify
  GitHub build provenance.
- GitHub build provenance is published by UniKern, but the browser Task
  Manager reports it as unknown until a trusted attestation verifier is
  integrated. No offline project signing key is implemented.
- Use a local path override only during active co-development, and update the
  pinned hash before release.

## Roadmap

1. v0.3.1: correctness, tests and trust baseline in both repositories.
2. v0.3.2: release manifest content verification and explicit attestation
   status; browser provenance verification remains unimplemented.
3. v0.4.0: single live kernel host worker and read-only Task Manager observer.
4. v0.5.0: UniKern portable core adapters, deterministic native simulator and
   bare-metal core check.
5. v0.6.0: UniKern x86-64 native boot in QEMU, evidenced by UniKern-side CI.
   The Task Manager remains a browser-host observer and does not verify native
   boot, SMP readiness or crypto boundaries. SMP readiness, crypto boundaries
   and anti-automation remain decision records only.
6. v0.7.0: UniKern interrupts, PIT timer and round-robin scheduler foundations,
   with single-core QEMU CI evidence on the UniKern side. The Task Manager
   observes the browser host and does not verify native scheduling, SMP or
   crypto.
7. v0.8.0: UniKern memory foundations, with QEMU CI evidence on the UniKern
   side. The Task Manager remains a browser-host observer and does not verify
   native memory management.
8. Real modules, IPC delivery and VFS.
9. Host bridge permissions and capability-scoped MCP service.
10. Desktop shell with file manager and super-settings application.
11. Native RISC-V and later ARM boot.
12. Defined Windows and Linux application compatibility subset with a public
   matrix. Selected Win32 and DirectX games may run through a compatibility
   layer; a blanket Windows or Xbox games promise is not made.

## Test

```bash
node --test tests/task-manager.test.mjs
node --check task-manager/app.js
node --check task-manager/verdict.js
```

## License

MIT. See [LICENSE](LICENSE).
