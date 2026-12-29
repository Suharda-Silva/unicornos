# UnicornOS Task Manager

The Task Manager is a separate, read-only diagnostic application. It loads a private copy of the UniKern WASM artifact, inspects the observability ABI, and reports module and event state without calling lifecycle or command functions.

It accepts any of these filenames:

- `UniKern.wasm`
- `unikern.wasm`
- `kernel.wasm`

## Run locally

Copy the compiled UniKern WASM into this directory without renaming it, then serve the folder:

```bash
python -m http.server 8081
```

Open `http://localhost:8081/`.

## Update the release manifest

After building a release kernel, replace the empty `sha256` in `kernel-manifest.json` with the artifact hash:

```bash
sha256sum UniKern.wasm
```

The Task Manager reports `warning` when the hash is missing and `compromised` when it does not match.

## Trust boundary

The Task Manager can detect a corrupted or unexpected kernel artifact. It cannot prove the browser, web server, or operating system is trustworthy. A compromised host can alter the page and its checks.
