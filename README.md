# Mechabellum Infinite Survival Expeditions

A ready-to-copy Windows mod pack for expanded offline Survival and unit experimentation.
Download the prepared ZIP from this repository's **Releases** page. You do not need Python, a patcher, or the source archive to play.

## Supported game version

| Item | Version |
| --- | --- |
| Game | Mechabellum, Windows x64, Steam public branch |
| Exact installed game version | **2.1.0.3.2386** |
| Developer update | **2.1.0.3**, released **December 3, 2026** |
| Steam build ID | **27110457** |
| Steam app ID | 669330 |
| Mod release | **0.1.0-preview**, prepared **December 6, 2026** |

The exact version comes from the installed game's Unity PlayerSettings; the build ID comes from Steam's installed app manifest. The developer's [official update announcement](https://steamcommunity.com/app/669330/announcements/) dates Update 2.1.0.3 to December 3. These dates describe the game update and the mod release separately.

## Download and install

1. Open **Releases** and download `Mechabellum-Infinite-Survival-Expeditions-v0.1.0-preview-game2.1.0.3.2386-build27110457.zip`.
   GitHub's automatic **Source code** downloads contain development files, not the playable mod pack.
2. Close Mechabellum.
3. In Steam, right-click Mechabellum, then choose **Manage > Browse local files**.
4. Back up these four existing files somewhere outside the game folder:

   ```text
   GameAssembly.dll
   Mechabellum_Data/level0
   Mechabellum_Data/resources.assets
   Mechabellum_Data/sharedassets0.assets
   ```

5. Extract the download. Copy its `GameAssembly.dll` and `Mechabellum_Data` folder into the game folder, alongside `Mechabellum.exe`. Accept replacement prompts.
6. Launch the game and start a **new solo Survival run** to test the starting health, officer selection, and wave changes.

The installed layout must look like this; do not create an extra nested mod folder:

```text
Mechabellum/
├── Mechabellum.exe             # Already installed by Steam
├── GameAssembly.dll           # Replace
└── Mechabellum_Data/
    ├── level0                 # Replace
    ├── resources.assets       # Replace
    └── sharedassets0.assets   # Replace
```

The ZIP also includes `INSTALL.txt`, `SHA256SUMS.txt`, and a release manifest. They describe the download and are not required by the game. The editable reinforcement CSV is a development input; players do not copy it into the game.

## What is included

- Automatic native offline startup; no manual firewall configuration is required to select offline gameplay.
- Survival extended to 100 rounds across all eight difficulties, with expanded enemy upgrade budgets and reusable formation candidates.
- Solo Survival enemy budget upgrades capped at displayed level `min(99, 9 + current wave)`; capped squads leave the upgrade candidate list so other squads can use the remaining budget.
- Solo Survival starting commander health of **16,000**, four times the original. Existing co-op health remains 30,000 per player.
- Unlimited per-unit Survival durability, while the original difficulty durability flags remain in place.
- Practice-style starting specialist/army selection in solo Survival, one opening reroll, and removal of the solo durability-rules intro popup.
- One base reinforcement reroll per round in solo Survival, plus bonuses from the active +1 reroll card.
- Curated reinforcement pools, Equipment Expansion guaranteed until selected, expanded unit-drop rounds, and an equal-odds owned-unit preference in the first unit-drop slot.
- Expanded unit-upgrade card eligibility, repeatable Death Knell packages, and fixes for repeated Experimental Death Knell grants and later-round availability.
- **Sturm**, an ordinary eligible solo-Survival starting specialist who grants Elite Specialist and 27 unit-upgrade cards, including their drawbacks.
- All available unit technologies selectable offline without the original four-selection limit, plus the requested cross-unit anti-air technologies.
- Maximum unit level **99** for players and enemies, extended stat/technology bonus tables, rank artwork for two-digit levels, and promotion/UI fixes.
- Kill-XP reward tables extended to 99 for all 101 unit entries, keeping the original levels 1–9 and continuing `XP at level 1 × (2 × defeated level − 1)`.
- Revised promotion-XP progression above level 9, reusable Research Center Field Recovery, removal of configured technology-shutdown effects, and selected friendly-fire flag changes.
- Faster Survival wave generation by rebuilding each promoted squad at its final level instead of after every intermediate promotion.

See [the detailed modification list](docs/MODIFICATIONS.md) for scope and exceptions, and [Sturm's card list](docs/STURM.md) for the starting bundle.

## Offline behavior and scope

The mod redirects normal login startup to the game's existing **Enter Offline Mode** handler. It does not modify Windows Firewall settings or block every network request made by Steam, telemetry, or other platform services.

The newest starting-selection, health, popup, reroll, and enemy wave-cap changes target **solo Survival**. Shared unit/technology definitions and the global level/kill-XP changes retain their broader offline scope. Co-op was not given the new solo starting-health or wave-cap settings. Do not treat this as an online multiplayer-compatible build.

## Uninstall, updates, and troubleshooting

- **Uninstall:** close the game and restore all four files you backed up.
- If you have no backup, use Steam's **Properties > Installed Files > Verify integrity of game files** to restore Steam's current files.
- Steam updates and integrity repairs can replace the mod files. This ZIP describes the exact build above; do not assume an older ZIP is suitable after a later update.
- If the mod seems absent, check that the files were copied beside `Mechabellum.exe`, replacement was accepted, and Steam has not restored the original files.
- Existing saves can retain old unit levels, technology selections, or reinforcement state. A new run is the clearest test of the full preset.

## Source and project status

This mod was developed incrementally. The public source archive contains the Python patch-development scripts and selected regression-test scripts; it does **not** contain our private backups, extracted game dumps, installed Python packages, local logs, or Steam account data.

**The historical scripts are not yet a standalone patcher or a one-command build from a clean game install.** They were written against particular intermediate files and research manifests. Some earlier changes were later replaced or reverted. Do not execute the archive in filename order. The shipped ZIP and its checksums identify the current preset.

`tools/package_release.py` is a working release-packaging tool: it verifies an already-modded installation against `release-config.json`, then produces the player folder and ZIP. It does not modify a clean game into the mod. See [source notes](src/README.md) and [publishing instructions](docs/PUBLISHING.md).

## Validation

Files in the release are copied from the installed modded game and verified with SHA-256. Native CPU-emulation tests cover all 101 × 99 kill-XP entries, direct-kill/assist/bonus/storage-limit reward scenarios, and the targeted startup, popup, opening selection, and wave-cap paths. Mocked engine/UI boundaries mean these are not complete gameplay tests.

This is a **preview** package. A clean-machine install and a complete 100-round playthrough have not been validated for this packaged release. [Validation details](docs/VALIDATION.md)

Unofficial project; not affiliated with Game River, Dreamhaven, or Steam. [Content notice](NOTICE.md)
