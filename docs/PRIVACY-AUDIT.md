# Publication privacy review

Scope: all files in the prepared source project, its local Git metadata, and every decompressed entry in the player release ZIP. This is not a whole-computer audit or a guarantee that every possible secret format can be detected.

## Findings and changes

- One personal Windows path was present in an archived development script. The publishing copy replaces it with a neutral workspace placeholder; the archive inventory hashes were regenerated.
- The original workspace could inherit an existing Git name and email. No old Git directory, history, remotes, credential files or hooks were copied. The new repository uses a neutral project name and an empty local email to prevent ordinary personal-email inheritance. A new pre-commit safeguard requires an explicitly configured dedicated-account GitHub noreply address.
- No recognized credential patterns or known local Steam-account, machine-name, profile-path or existing Git-identity markers were found in the scanned player archive. The audit reports counts, never matched secret values.
- Email-like strings and a Windows user path embedded in the Unity asset files were all also present in the corresponding original-game backups. No new values in those categories were introduced by the mod. Original vendor/build information remains in the game binaries; arbitrary binary strings were not removed.
- The player ZIP contains only the four modded game files plus installation instructions, a checksum list and a release manifest. ZIP entry names are relative, with no archive or entry comments. It contains no Steam app manifest, account saves, research workspace, Git directory, credentials or logs.
- The playable ZIP and its checksum are kept in a separate sibling release-files folder. They are not source files to commit. Backups and the original development folder remain private and unchanged.

## Limits and publication identity

Automated pattern scans can miss unknown formats, encoded secrets or identifiers not known to the auditor. Matches were compared in memory without publishing their values. This review did not inspect unrelated machine files or credential stores.

A public GitHub repository reveals its owner and commit identity. Use the dedicated account and its GitHub-provided noreply email; no setup can make a public account or its activity anonymous. Credentials must never be embedded in source, remote URLs, shell commands, release files or screenshots. Future authentication should use a secure local prompt with isolated Git configuration. No authentication token was created or supplied, and nothing was committed or uploaded during this preparation.
