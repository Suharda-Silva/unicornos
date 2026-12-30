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
authority. Browser-profile health checks detect corrupted or unexpected
artifacts; they do not prove the browser or host operating system is
uncompromised.
