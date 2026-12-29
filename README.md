# UnicornOS

UnicornOS is a secure, modular operating system built around the [UniKern](https://github.com/Suharda-Silva/unikern) kernel.

This repository owns the system layer: the read-only Task Manager, shell, desktop environment, drivers, compatibility layers, and release integration. The kernel itself lives in the separate UniKern repository.

## Development transparency

This project is **AI-assisted**. Code, documentation, tests, and design work are generated with AI tools under human direction and review. We do not claim that the implementation is entirely hand-written.

AI-assisted does not mean unreviewed. Changes should pass CI, and security-sensitive components require explicit review before release. Known limitations will be documented instead of presenting generated code as production-ready.

## Repository boundary

| UnicornOS owns | UniKern owns |
|---|---|
| Task Manager | Kernel core |
| Shell and terminal UI | Scheduler and memory |
| Desktop environment | Capability enforcement |
| Drivers and host bridge | IPC primitives |
| Compatibility layers | Browser and native ABI |
| Installer and releases | Kernel build artifacts |

## Current status

The system layer is at Phase 0. The first component will be the read-only Task Manager described in the project plan.

The Task Manager will:

- Run independently of the kernel
- Verify the loaded UniKern build hash
- Probe kernel responsiveness and memory pressure
- Inspect module and capability state through read-only RPC
- Maintain a tamper-evident audit log
- Report healthy, degraded, compromised, or unknown status

## UniKern integration

UnicornOS should consume tagged UniKern releases rather than copy kernel source into this repository.

- Pin a released `unikern.wasm` and its `SHA256SUMS` file.
- Verify the hash before loading the kernel.
- Keep the ABI version in the integration manifest.
- Use a git submodule or local path override only during active co-development.

## Roadmap

1. Task Manager specification and RPC schema
2. Read-only Task Manager worker
3. Browser shell integration
4. Module isolation and IPC client
5. Virtual file system
6. Host bridge and permissions
7. Compatibility layers
8. Desktop shell
9. Native integration

## License

MIT.
