# Publishing the prepared project

## What goes to GitHub

Commit README, docs, source, tests, data, tools and `release-config.json`. `dist/` and `releases/` are generated locally and ignored by Git. Do not drag the entire research workspace into GitHub; it contains backups, extracted game data, logs, libraries and obsolete installers.

GitHub blocks individual files larger than 100 MiB in regular Git repositories. Our `sharedassets0.assets` exceeds that limit, so attach the prepared ZIP to **GitHub Releases** instead. Each release asset must be under 2 GiB. References: [large files](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github), [releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).

## First publication

1. Review the project name, README, modification list and content notice.
2. Add this existing local repository to GitHub Desktop, or use Git from a terminal.
3. Make the initial source/documentation commit using a dedicated public commit identity. Publish the repository to your GitHub account. Nothing in this folder setup publishes remotely by itself.
4. On GitHub, open **Releases > Draft a new release**. Use tag `v0.1.0-preview` and title `Infinite Survival Expeditions 0.1.0-preview — Mechabellum 2.1.0.3.2386 (build 27110457)`.
5. Use `docs/RELEASE_NOTES.md` as the release description.
6. Attach the audited ZIP and matching `.sha256` from the separate sibling folder `Mechabellum-Infinite-Survival-Expeditions-Release-Files`. The ZIP is the player download; GitHub's automatic Source code ZIP is not the playable pack.
7. Publish after reviewing the contents. Select a license for your own source if you want to grant reuse rights; the content notice does not license the original game assets.

## Repackage this exact preset

Run with Python 3.10+:

```powershell
python tools/package_release.py --game-dir "C:\Program Files (x86)\Steam\steamapps\common\Mechabellum"
python tools/verify_release.py "releases/Mechabellum-Infinite-Survival-Expeditions-v0.1.0-preview-game2.1.0.3.2386-build27110457.zip"
```

The packaging tool reads an already-modded installation, checks all four release hashes before copying, and refuses unexpected files. It does not patch the game and cannot rebuild the mod from a clean install. Existing package files are not overwritten unless `--replace` is supplied.

## Privacy and authentication

This publication copy starts with a fresh local Git repository: no old Git history, remotes, hooks or credentials are copied. Its local email is deliberately blank to override an inherited personal email. A newly authored local pre-commit safeguard requires a repo-local GitHub noreply email and matching effective author/committer identities before a normal commit proceeds. This is a convenience safeguard and can be bypassed; review the identity before publishing. Do not remove this safeguard by accepting an inherited personal email. Use the dedicated account’s GitHub-provided noreply address (copy it from that account’s email settings) and the intended public display name. These values will be visible in commits. The repository owner is also public.

A personal access token is managed under **account/profile Settings**, not the repository Settings menu. The direct [fine-grained token page](https://github.com/settings/personal-access-tokens) is the same regardless of which repository is open. Select only the intended repository, short expiration and Contents read/write. Do not paste a token into chat, source files, a remote URL, shell commands, logs or screenshots. Authentication can be set up separately using a secure local prompt. No token is needed to review this prepared source folder.

The local empty credential helper resets ordinary inherited helper entries. It is not a sandbox for all machine-wide Git configuration: future publishing commands must also avoid inherited URL rewrites, authorization headers and credential environment variables. Do not change global Git credentials for this project. Nothing has been uploaded or committed during preparation.

The privacy audit checks the intended source and player archive; it does not certify anonymity or audit unrelated machine files. See `PRIVACY-AUDIT.md`.
