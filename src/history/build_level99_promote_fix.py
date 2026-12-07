"""Correct the inline level caps missed by the initial level-99 patch."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,sys,shutil
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
prev=json.loads((P/'latest-no-technology-shutdown.json').read_text());assert prev['installed']
G=Path(prev['game_path']);source=G/'GameAssembly.dll'
expected={f['source']:f['modified_sha256'] for f in prev['files']};expected.update(prev['preserved_files'])
assert all(sha(p)==h for p,h in expected.items()),'Installed baseline has changed'
R=P/'level99-promote-fix'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=R/'backup/GameAssembly.dll';backup.parent.mkdir(parents=True);shutil.copyfile(source,backup)
assert sha(backup)==expected[str(source)]
b=bytearray(backup.read_bytes());pe=pefile.PE(data=b,fast_load=True);edits=[]
for rva,old,new,label in [
 (0x1c0801c,'bd08000000','bd62000000','CardElement constructor initializes stored maximum to 99'),
 (0x1c06ae2,'b908000000','b962000000','Displayed upgrade cost resolves target levels through 99'),
 (0x1c16948,'b908000000','b962000000','Upgrade action cost check resolves target levels through 99'),
 (0x1ccfc2e,'ba08000000','ba62000000','Survival enemy upgrade budget remaining level range'),
 (0x1ccf975,'ba08000000','ba62000000','Survival enemy upgrade selection remaining level range'),
 (0x1cdc198,'83f808','83f862','Map-level promotion action accepts levels below 99'),
]:
 off=pe.get_offset_from_rva(rva);old=bytes.fromhex(old);new=bytes.fromhex(new)
 assert b[off:off+len(old)]==old,(hex(rva),b[off:off+len(old)].hex())
 b[off:off+len(old)]=new
 edits.append(dict(rva=rva,offset=off,before=old.hex(),after=new.hex(),label=label))
original=backup.read_bytes();changed=[j for j,(x,y) in enumerate(zip(original,b)) if x!=y]
assert changed==sorted(x['offset']+(2 if len(bytes.fromhex(x['before']))==3 else 1) for x in edits) and len(original)==len(b)
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True);stage.write_bytes(b)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,
 previous_manifest=str(Path(prev['run'])/'manifest.json'),edits=edits,
 files=[dict(relative_path='GameAssembly.dll',source=str(source),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))],
 preserved_files={p:h for p,h in expected.items() if p!=str(source)},
 validation=dict(exactly_six_changed_bytes=True,all_other_native_bytes_preserved=True,all_assets_unchanged=True,backup_verified=True))
for p in [P/'latest-level99-promote-fix.json',R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),edits=edits,sha256=sha(stage)),indent=2))
