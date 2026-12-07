"""Package an already-modded, checksum-matching install. Never edits the game."""
from __future__ import annotations
import argparse
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GAME_FILES = {
    'GameAssembly.dll',
    'Mechabellum_Data/level0',
    'Mechabellum_Data/resources.assets',
    'Mechabellum_Data/sharedassets0.assets',
}
EXTRAS = {'INSTALL.txt', 'SHA256SUMS.txt', 'release-manifest.json'}

def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--game-dir', type=Path, required=True)
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--replace', action='store_true')
    args = parser.parse_args()
    config = json.loads((ROOT / 'release-config.json').read_text(encoding='utf8'))
    records = config['files']
    if {x['path'] for x in records} != GAME_FILES or len(records) != 4:
        raise SystemExit('Release configuration must identify exactly the four approved game files.')
    game = args.game_dir.resolve()
    for row in records:
        source = game / row['path']
        if not source.is_file() or source.stat().st_size != row['size'] or digest(source) != row['sha256']:
            raise SystemExit(f"Unexpected source file: {row['path']}. This tool packages only the recorded modded preset.")
        print(f"Verified source: {row['path']}", flush=True)
    if args.check_only:
        print('All source files match. Nothing copied or changed.')
        return
    package_name = config['package_folder']
    if Path(package_name).name != package_name or '/' in package_name or chr(92) in package_name:
        raise SystemExit('Invalid package folder name.')
    folder = (ROOT / 'dist' / package_name).resolve()
    if folder.parent != (ROOT / 'dist').resolve() or folder == game or game in folder.parents:
        raise SystemExit('Invalid packaging destination.')
    release_name = config['release_asset']
    if Path(release_name).name != release_name or not release_name.endswith('.zip'):
        raise SystemExit('Invalid release ZIP filename.')
    archive = ROOT / 'releases' / release_name
    if (folder.exists() or archive.exists()) and not args.replace:
        raise SystemExit('Package already exists; use --replace only when intentionally refreshing it.')
    allowed = GAME_FILES | EXTRAS
    if folder.exists():
        unexpected = {p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()} - allowed
        if unexpected:
            raise SystemExit(f'Unexpected files already in package folder: {sorted(unexpected)}')
    folder.mkdir(parents=True, exist_ok=True)
    archive.parent.mkdir(parents=True, exist_ok=True)
    for row in records:
        target = folder / row['path']
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(game / row['path'], target)
        if digest(target) != row['sha256']:
            raise SystemExit(f"Copy verification failed: {row['path']}")
        print(f"Copied and verified: {row['path']}", flush=True)
    (folder / 'release-manifest.json').write_text(json.dumps(config, indent=2) + '\n', encoding='utf8')
    checksums = ''.join(f"{x['sha256']}  {x['path']}\n" for x in records)
    (folder / 'SHA256SUMS.txt').write_text(checksums, encoding='ascii', newline='\n')
    instructions = f"""{config['project_name']} {config['mod_version']}
Mechabellum {config['game_version']}, Steam build {config['steam_build_id']}.
Game update {config['game_update']} released {config['game_update_release_date']}.

1. Close Mechabellum.
2. Steam > Mechabellum > Manage > Browse local files.
3. Back up GameAssembly.dll and Mechabellum_Data/level0, resources.assets,
   sharedassets0.assets outside the game folder.
4. Copy this ZIP's GameAssembly.dll and Mechabellum_Data folder beside the
   existing Mechabellum.exe. Accept replacement prompts. Do not create an
   extra nested mod folder.
5. Launch the game. Native offline startup is automatic. Start a new solo
   Survival run to test the full preset.

No Python, source scripts, CSV, patcher or firewall setup is needed by players
for selecting offline gameplay. This is not a system-level network block.
INSTALL.txt, SHA256SUMS.txt and release-manifest.json are informational.
To uninstall, restore all four backups with the game closed, or use Steam's
Verify integrity of game files to restore Steam's current files.
Preview release: clean-machine installation and full 100-round gameplay have
not been validated. See the repository README for scope and limitations.
"""
    (folder / 'INSTALL.txt').write_text(instructions, encoding='utf8')
    temp = archive.with_suffix('.zip.partial')
    date = tuple(map(int, config['mod_release_date'].split('-'))) + (0, 0, 0)
    with zipfile.ZipFile(temp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as z:
        for path in sorted(allowed):
            info = zipfile.ZipInfo(path, date_time=date)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            print(f'Zipping: {path}', flush=True)
            with (folder / path).open('rb') as src, z.open(info, 'w', force_zip64=True) as dst:
                shutil.copyfileobj(src, dst, length=4 * 1024 * 1024)
    if temp.stat().st_size >= 2 * 1024**3:
        raise SystemExit('ZIP exceeds the GitHub Releases single-asset size limit.')
    temp.replace(archive)
    checksum = digest(archive)
    archive.with_suffix('.zip.sha256').write_text(f'{checksum}  {archive.name}\n', encoding='ascii')
    print(json.dumps({'zip': str(archive), 'bytes': archive.stat().st_size, 'sha256': checksum, 'game_files_changed': False}, indent=2))

if __name__ == '__main__':
    main()
