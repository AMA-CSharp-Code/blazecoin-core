# Blazecoin release signing key

Each Blazecoin Core release has a `SHA256SUMS` file listing the hash of every download.
From 2.1.5 on, that file is signed with the key in this folder, and the signature is
published beside it as `SHA256SUMS.asc`.

| | |
|---|---|
| Identity | `Blazecoin Release Signing <releases@blazecoin.co.uk>` |
| Type | ed25519, created 2026-12-09, no expiry |
| Fingerprint | `D917 DA4A D9EA 8B1A C026  CA44 6915 9512 7A77 ACDD` |
| Public key | [`blazecoin-release-signing-public.asc`](blazecoin-release-signing-public.asc) |

## Checking a download

Put the download, `SHA256SUMS` and `SHA256SUMS.asc` in one folder, then:

```
gpg --import blazecoin-release-signing-public.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --ignore-missing --check SHA256SUMS
```

The second command must report a good signature and the fingerprint above. The third must
report `OK` for the file you downloaded.

`gpg` will warn that the key is not certified with a trusted signature. That is expected:
it means you have not told your own `gpg` that you trust this key. What matters is that the
fingerprint it prints is the one above. Compare it with a second source before relying on it.

Releases before 2.1.5 have a `SHA256SUMS` file and no signature.
