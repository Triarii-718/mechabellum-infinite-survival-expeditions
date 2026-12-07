# Patch-development source archive

The source of this mod is the code that edits native instructions, adds native helper routines, modifies Unity asset/configuration objects, generates rank artwork, and validates those edits. The modified `GameAssembly.dll` and Unity asset files are the compiled/serialized game output, not the patcher source.

`history/` preserves the actual development scripts, including earlier approaches later superseded. The scripts are intentionally archived rather than presented as a finished reusable patcher. Most reference intermediate `latest-*.json` manifests, stock/backup game files, generated indices, or the original research workspace. Those private inputs and the original game content are not bundled here. Personal absolute path literals have been replaced with neutral placeholders for publication. Archive hashes describe these sanitized copies. The scripts still require reconstruction of the missing development environment.

Do not run all scripts or old installers in sequence against a live installation. The archive excludes the old installation wrappers. Public release tooling lives in `tools/`; its packaging and ZIP-verification commands are runnable with standard Python.

## Next source milestone

Consolidate the current preset into ordered, version-checked recipes that transform a clean supported game install into exactly the four release hashes. Resolve dependencies and superseded operations, replace local paths/manifests with portable inputs, and run the regression suite from a documented environment. Until that work is finished, this repository makes no claim of a reproducible build-from-clean command.

`history/index.json` inventories the archived scripts and whether a matching regression-test file was included. `requirements-research.txt` records the observed Python library versions; it does not restore missing game files or research manifests.
