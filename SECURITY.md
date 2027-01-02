# Security policy

## Reporting a vulnerability

Do not publish exploit details in a public issue. Report security concerns
privately to the maintainer through GitHub private vulnerability reporting if
enabled for the repository, or by contacting the repository owner through
their GitHub profile and asking for a private channel.

Include the affected version or commit, reproduction steps, impact and any
suggested fix. Please allow time for a fix and coordinated disclosure.

## Supported versions

UnicornOS is pre-1.0. Security fixes land on `main` and in the next tagged
release. Older browser bundles should be replaced rather than patched in
place.

## Security claims

The Task Manager observer is read-only and separate from any recovery
authority. For the pinned UniKern 0.7.0, ABI 4 artifact, it checks the exact
WASM SHA-256 (`0f71eef407003102cab8945137f3aaa763fc6bcf31ef206edbf4d226c497260b`)
against the local pin and the v1 release manifest. It validates
manifest structure and internal artifact, module manifest and bundle hash
bindings, and checks module files and the bundle archive when available.
Detected content mismatches and malformed manifests produce a compromised
verdict. It compiles the artifact to inspect imports and exports but does
not instantiate a private kernel.

The Task Manager connects to the same-origin kernel host using protocol v1
as an observer, and requests snapshots and subscribes to events. Snapshot
data feeds behavioural health checks and the live modules, IPC, event and
principal views. Missing or stale snapshots are unknown or warning, never
healthy. Snapshot values are host self-reports, not authenticated evidence.
The principal list contains same-origin unauthenticated clients and their
protocol roles, not verified human, bot or agent identities.

These checks establish content consistency with the supplied manifest, not
the authenticity of the manifest or its claimed build. The browser Task
Manager does not verify GitHub build provenance signatures, certificate
chains, repository identity or workflow identity. A release with a valid
content manifest therefore remains attestation-unknown and cannot be called
fully verified by this page. Verify GitHub provenance separately with a
trusted verifier.

Browser-profile health checks do not prove the browser, web server, kernel
host or host operating system is uncompromised. There is no client
authentication, and same-origin scripts can request the control role. The
observer restriction is protocol enforcement rather than cryptographic
isolation. Stop, lock and repair actions are not part of the observer; they
require a future authenticated and authorised control or recovery service
with confirmation and audit logging. No offline project signing key or
native secure-boot attestation is implemented.

UniKern 0.7.0's interrupts, PIT timer and round-robin scheduler foundations
have UniKern-side QEMU CI evidence on a single core. This is not a Task Manager
verification: it observes the browser host and does not verify native
scheduling, SMP or crypto. SMP, crypto boundaries and anti-automation remain
decision records only, not implemented or verified capabilities.
