# Validation and remaining checks

The four distributed files are copied from the current modded installation and checked against release-config.json. Archive verification checks every file's SHA-256 and archive CRC, plus the exact root layout.

Development simulations executed native code at the default DLL address and an alternate address:

- All 101 kill-XP rows and every level 1–99: 9,999 entries per address.
- 2,424 kill-reward scenarios per address: direct kills, two-assist sharing, +50% recipient bonuses and stored-XP limits.
- Opening reroll, card replacement, reset and callback paths.
- Wave-cap helpers across 100 rounds, full generator scenarios and co-op/other-mode controls.
- Exact typed Survival rules-popup handler: 800 solo round/difficulty cases per address, plus controls preserving co-op/other-mode behavior.
- Native login coroutine, offline-state changes and menu entry with countdown/event-listener variants.

Metadata resolution, managed collection/allocation, eligible-unit selection and Unity/UI boundaries were mocked as documented by the component tests. Some reward simulations also model exact fixed-point primitives. These tests are stronger than an arithmetic-only spreadsheet, but are not a live match or packet capture.

The latest offline-startup change was not live-playtested before packaging. A fresh-machine drag-and-drop install, restored saves and a complete 100-round run remain to be tested. Player XP caps and sharing are intentionally retained. No claim is made that all unrelated bugs in level-99 gameplay have been eliminated.

Historical component reports used earlier intermediate DLL hashes. Their digests describe those test subjects, not the final release. The final four-file digests are in release-config.json and the ZIP's SHA256SUMS.txt. The later modifications were checked to preserve unrelated native bytes and asset objects. See validation-summary.json for the compact historical evidence.
