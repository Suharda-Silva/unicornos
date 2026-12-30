# Contributing to UnicornOS

## Branches and pull requests

- `main` is always buildable.
- Use short-lived branches named `feat/<topic>`, `fix/<topic>` or
  `docs/<topic>`.
- Open a pull request for Task Manager, trust, recovery, host bridge,
  compatibility and security changes.
- Every pull request states what changed, why, how it was tested, whether the
  UniKern ABI or pinned artifact changed, and whether AI tools materially
  contributed.

AI-assisted contributions are allowed. The contributor remains responsible
for reviewing and testing the result.

## Verification

Run the Node test suite in the README before opening a pull request. Verdict
logic changes need fixture tests for healthy, warning and compromised states.
Do not weaken a test or security check to make CI pass.

Documentation claims must match the mechanism that exists. If a component is
a stub, a private-copy inspector or a future milestone, say so plainly.

## Issues

Use issues for bugs with reproduction steps, milestone tasks with acceptance
criteria, compatibility reports and non-sensitive design questions. Do not
publish exploit details in a public issue; see `SECURITY.md`.
