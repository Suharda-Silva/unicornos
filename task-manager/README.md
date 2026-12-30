# UnicornOS Task Manager

The Task Manager is a separate, read-only diagnostic application. It loads a
private copy of the UniKern WASM artifact, checks it structurally and against
the pinned hash before instantiation, inspects ABI 4 observability exports
with explicit bounds, and reports integrity, structural safety, behavioural
health and attestation as separate categories.

It does not yet observe the live terminal kernel. That requires the single
kernel host worker milestone, with separate terminal and observer channels.

## Run locally

Copy the compiled UniKern artifact into this directory with the canonical
name and its release manifest. If available, also copy the bundle archive
named by `bundle.name` and module manifests at their listed paths. Then serve
the folder:

```bash
cp /path/to/unikern.wasm /path/to/unikern-release-manifest.json .
python3 -m http.server 8081
```

Open <http://localhost:8081/>.

Temporary fallbacks for `UniKern.wasm` and `kernel.wasm` from older downloads
will be removed in v0.4.0. New workflows must use `unikern.wasm`.

## Release manifest

`kernel-manifest.json` pins UniKern 0.3.2, ABI 4, the expected SHA-256,
expected modules and bootloader artifact name. The pinned WASM SHA-256 is
`6513c1b5f7266be7febe62e68823c17fbc2fb76451183ece9531d0cba225c6fc`.
`unikern-release-manifest.json` is the release's v1 content manifest. Keep it
beside `unikern.wasm`:

```bash
sha256sum unikern.wasm
```

Before instantiation, the Task Manager checks the release manifest schema,
version and ABI against the pin, the canonical artifact name, the exact WASM
bytes, and the manifest's module and bundle hash bindings. It verifies module
manifest files and the web bundle archive when available alongside the
Task Manager. It does not unpack the web bundle archive or independently
authenticate release metadata.

Verdict rules:

- Missing required exports or unexpected imports: compromised, and the kernel
  is not instantiated.
- Pinned hash, release-manifest metadata, artifact name, or available bundle
  hash mismatch: compromised before instantiation.
- Actual ABI mismatch: compromised after the private kernel copy is
  instantiated.
- A malformed or internally inconsistent release manifest: compromised.
- Missing release manifest: unsigned and warning. A valid manifest with no
  verified provenance: unknown and warning. Neither can produce a healthy
  verdict.
- An externally verified attestation would be a separate `attested` state,
  but this browser implementation does not produce that state.
- Truncated event log: warning with the oldest retained sequence.

## Trust boundary

The Task Manager can detect a corrupted or unexpected kernel artifact and
reported policy violations. It checks content consistency, not provenance
authenticity. It does not verify GitHub's attestation signature, certificate
chain, repository identity or workflow identity. The release manifest is
served from the same origin and is not an independent trust anchor.

Use a trusted GitHub attestation verifier separately before claiming that
GitHub produced the manifest and artifacts. The browser cannot prove the
browser, web server or host operating system is trustworthy, and a
compromised host can alter the page and its checks.

The observer is read-only. Recovery actions belong to a separate signed
recovery authority with user confirmation.
