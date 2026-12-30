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

## Current status: v0.3.1 baseline

The first system component is the read-only Task Manager in
[`task-manager/`](task-manager/). Against UniKern 0.3.1, ABI 4, it:

- Loads the canonical `unikern.wasm` artifact, with temporary fallbacks for
  older filenames.
- Checks imports and required exports structurally before instantiation.
- Verifies boot magic, ABI, security mode, module registry, capability masks,
  startable flags and sequenced events with explicit bounds.
- Compares SHA-256 with the committed release manifest.
- Separates verdicts into integrity, structural safety, behavioural health
  and attestation.
- Reports a passing artifact as `healthy (unattested)` until signed release
  manifests land.

Known limitation: the Task Manager instantiates a private copy of the kernel.
It verifies the artifact and a fresh boot, but it does not yet observe the
live terminal kernel. Live observation arrives with the single kernel host
worker milestone, where the terminal and observer connect through separate
channels and the observer protocol has no mutation operation.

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

- Pin the released `unikern.wasm`, version, ABI and SHA-256 in
  `task-manager/kernel-manifest.json`.
- Verify GitHub build provenance for the artifact where available.
- Signed release manifests are the v0.3.2 milestone, starting with GitHub
  attestations before any offline project signing key.
- Use a local path override only during active co-development, and update the
  pinned hash before release.

## Roadmap

1. v0.3.1: correctness, tests and trust baseline in both repositories.
2. v0.3.2: signed release manifest and Task Manager signature verification.
3. v0.4.0: single live kernel host worker with terminal and observer channels.
4. v0.5.0: portable core adapters and deterministic simulator.
5. Real modules, IPC delivery and VFS.
6. Host bridge permissions and capability-scoped MCP service.
7. Desktop shell with file manager and super-settings application.
8. Native x86-64 boot in a virtual machine, then RISC-V and later ARM.
9. Defined Windows and Linux application compatibility subset with a public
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
