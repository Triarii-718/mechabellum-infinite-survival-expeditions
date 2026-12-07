"""Read-only verification of the player ZIP against the public release config."""
from __future__ import annotations
import argparse
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zip', type=Path)
    args = parser.parse_args()
    config = json.loads((ROOT / 'release-config.json').read_text(encoding='utf8'))
    expected = {x['path']: x for x in config['files']}
    extras = {'INSTALL.txt', 'SHA256SUMS.txt', 'release-manifest.json'}
    with zipfile.ZipFile(args.zip) as z:
        names = z.namelist()
        if len(names) != len(set(names)) or set(names) != set(expected) | extras:
            raise SystemExit(f'Unexpected archive layout: {names}')
        for name, row in expected.items():
            info = z.getinfo(name)
            if info.file_size != row['size']:
                raise SystemExit(f'Wrong file size: {name}')
            h = hashlib.sha256()
            with z.open(name) as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    h.update(block)
            if h.hexdigest() != row['sha256']:
                raise SystemExit(f'Hash mismatch: {name}')
            print(f'Verified ZIP file and CRC: {name}', flush=True)
        if json.loads(z.read('release-manifest.json')) != config:
            raise SystemExit('Embedded release manifest differs from the repository config.')
        sums = ''.join(f"{x['sha256']}  {x['path']}\n" for x in config['files'])
        if z.read('SHA256SUMS.txt').decode('ascii').splitlines() != sums.splitlines():
            raise SystemExit('Checksum list differs from expected files.')
        if config['game_version'] not in z.read('INSTALL.txt').decode('utf8'):
            raise SystemExit('Installation instructions lack the exact game version.')
    archive_hash = hashlib.sha256()
    with args.zip.open('rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            archive_hash.update(block)
    sidecar = args.zip.with_suffix('.zip.sha256')
    if not sidecar.is_file() or sidecar.read_text(encoding='ascii').strip() != f'{archive_hash.hexdigest()}  {args.zip.name}':
        raise SystemExit('ZIP sidecar checksum is missing or mismatched.')
    print(json.dumps({'passed': True, 'game_files': len(expected), 'metadata_files': len(extras), 'zip_bytes': args.zip.stat().st_size, 'zip_sha256': archive_hash.hexdigest(), 'no_game_changes': True}, indent=2))

if __name__ == '__main__':
    main()
