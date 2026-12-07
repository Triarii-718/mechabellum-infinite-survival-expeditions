# Historical native regression scripts

`history/` contains selected CPU-emulation and data-validation scripts from development. They use mocked game/Unity boundaries and depend on intermediate manifests and fixtures from the research workspace. They are evidence and source material, not a portable test suite yet. Do not interpret their presence as a clean-machine test of this ZIP.

The release itself is validated by `python tools/verify_release.py <zip>`; this checks archive paths, CRCs and SHA-256 values against `release-config.json` without launching or modifying the game.
