# UnicornOS Task Manager

The Task Manager is a separate, read-only diagnostic application. It loads a
private copy of the UniKern WASM artifact, checks it structurally before
instantiation, inspects the ABI 4 observability exports with explicit bounds,
and reports integrity, structural safety, behavioural health and attestation
as separate categories.

It does not yet observe the live terminal kernel. That requires the single
kernel host worker milestone, with separate terminal and observer channels.

## Run locally

Copy the compiled UniKern artifact into this directory with the canonical
name, then serve the folder:

```bash
cp /path/to/unikern.wasm .
python3 -m http.server 8081
```

Open <http://localhost:8081/>.

Temporary fallbacks for `UniKern.wasm` and `kernel.wasm` from older downloads
will be removed in v0.4.0. New workflows must use `unikern.wasm`.

## Release manifest

`kernel-manifest.json` pins the UniKern version, ABI, expected SHA-256,
expected modules and bootloader artifact name. Update it only from a verified
UniKern release artifact:

```bash
sha256sum unikern.wasm
```

Verdict rules:

- Missing required exports or unexpected imports: compromised, and the kernel
  is not instantiated.
- Hash mismatch or ABI mismatch: compromised.
- Missing or empty expected hash: warning. It can never produce a verified
  healthy verdict.
- Passing artifact checks: `healthy (unattested)` until signed release
  manifests land in v0.3.2.
- Truncated event log: warning with the oldest retained sequence.

## Trust boundary

The Task Manager can detect a corrupted or unexpected kernel artifact and
reported policy violations. It cannot prove the browser, web server or host
operating system is trustworthy. A compromised host can alter the page and
its checks.

The observer is read-only. Recovery actions belong to a separate signed
recovery authority with user confirmation.
