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
authority. For the pinned UniKern 0.3.2 artifact, it checks the exact WASM
SHA-256 against the local pin and the v1 release manifest. It validates
manifest structure and internal artifact, module manifest and bundle hash
bindings, and checks module files and the bundle archive when available.
Detected content mismatches and malformed manifests produce a compromised
verdict before WASM instantiation.

These checks establish content consistency with the supplied manifest, not
the authenticity of the manifest or its claimed build. The browser Task
Manager does not verify GitHub build provenance signatures, certificate
chains, repository identity or workflow identity. A release with a valid
content manifest therefore remains attestation-unknown and cannot be called
fully verified by this page. Verify GitHub provenance separately with a
trusted verifier.

Browser-profile health checks do not prove the browser, web server or host
operating system is uncompromised. The Task Manager inspects a private kernel
copy, not the live terminal kernel. No offline project signing key or native
secure-boot attestation is implemented.
