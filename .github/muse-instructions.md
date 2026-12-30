# UnicornOS Copilot instructions

UnicornOS is a product and open source operating system by Suharda (Su)
Silva, built around the UniKern kernel in the separate `unikern` repository.
This repository owns the Task Manager, recovery experience, shell, desktop,
system services, host bridge policy, compatibility layers, installer and
integrated releases. It consumes pinned UniKern releases and verifies their
hashes; it never copies kernel source.

## Read before changing code

`README.md`, `task-manager/README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and
the UniKern ABI and threat model for the pinned kernel version.

## Rules

- Go is for system services, tooling and WASM components. Rust and Zig do
  kernel-adjacent and native work. JavaScript, Python, Lua and Java are
  sandboxed runtimes.
- One pull-request-sized task at a time on a short-lived branch. No direct
  commits to `main` for security, Task Manager verdict or release changes.
- Task Manager shows every principal using the OS and kernel: human users,
  bots, AI agents, MCP clients and system services, with identity, owner,
  session, capabilities, resource use and network activity. Users can stop
  their own bots and AI agents; admins can lock user sessions. It must keep
  working when the shell and applications crash.
- The Task Manager observer is read-only. Stop, lock and repair actions go
  through a separate privileged control or recovery service with
  authentication, authorisation, confirmation and an audit log, enforced by
  the kernel.
- MCP is a capability-scoped system service, not kernel code.
- An unsigned or unattested kernel artifact never reads as fully verified.
  Integrity, structural safety, behavioural health and attestation are
  separate verdict categories.
- Never weaken a test or security check to make CI pass. Report the
  conflict instead.
- Documentation claims must match the mechanism that exists. British
  English, no em dashes or double dashes.
- Preserve the MIT licence and AI-assisted disclosure. Disclose AI
  contribution in every pull request.
- Resource budgets: native ISO under 2 GB without emulation layers, under
  3 GB with them; system RAM at most 2 GB, averaging 1 GB or less.

## Evidence expected in every pull request

Files changed, tests run with results, CI status, pinned kernel version and
hash, known limitations, and anything needing a human decision.
