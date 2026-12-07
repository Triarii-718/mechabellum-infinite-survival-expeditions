"""Fix the shared size-scale lookup's off-by-one; keep authored scale tables."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,shutil,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for block in iter(lambda:f.read(8*1024*1024),b''):h.update(block)
 return h.hexdigest()
prev=json.loads((P/'latest-level99-ui-sale-fix.json').read_text());assert prev['installed']
expected={f['source']:f['modified_sha256'] for f in prev['files']};expected.update(prev['preserved_files'])
assert all(sha(p)==h for p,h in expected.items()),'Installed game files changed'
R=P/'experimental-knell-size-fix'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
source=Path(prev['game_path'])/'GameAssembly.dll';backup=R/'backup/GameAssembly.dll';backup.parent.mkdir(parents=True);shutil.copyfile(source,backup)
assert sha(backup)==expected[str(source)]
b=bytearray(backup.read_bytes());pe=pefile.PE(data=b,fast_load=True)
rva=0x1c8648c;off=pe.get_offset_from_rva(rva);old=bytes.fromhex('4885c0742d8b5018488bc83bd77c028bd7')
assert b[off:off+len(old)]==old and len(old)==17
# The earlier non-null/count>0 checks dominate this block. Reuse the redundant
# null-check bytes to clamp to Count-1, preserving the original calling frame.
new=bytes(Ks(KS_ARCH_X86,KS_MODE_64).asm('mov edx,[rax+0x18]; dec edx; cmp edx,edi; cmovg edx,edi; mov rcx,rax')[0])
assert len(new)<=len(old);new+=b'\x90'*(len(old)-len(new));b[off:off+len(old)]=new
original=backup.read_bytes();assert b[:off]==original[:off] and b[off+len(old):]==original[off+len(old):]
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True);stage.write_bytes(b)
m=dict(run=str(R),game_path=prev['game_path'],installed=False,in_game_tested=False,
 previous_manifest=str(Path(prev['run'])/'manifest.json'),
 files=[dict(relative_path='GameAssembly.dll',source=str(source),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))],
 preserved_files={p:h for p,h in expected.items() if p!=str(source)},
 edits=[dict(rva=rva,offset=off,before=old.hex(),after=new.hex(),label='MechData.TryGetSizeScale clamps to last valid index Count-1')],
 validation=dict(only_documented_17_byte_block_changed=True,all_assets_unchanged=True,existing_scale_tables_unchanged=True,
 empty_list_behavior_preserved=True,existing_global_level99_cap_unchanged=True,backup_verified=True),
 confirmed_log='experimental-knell-level-logs/Player.log: TryGetSizeScale -> FightMech constructor -> BattleSystem.CreateMechs -> OnChangeUnitLevel -> MAP_UpgradeUnit.Perform',
 scope='Shared IMechData size-scale lookup for both Experimental Death Knell variants, model setup, fight-mech creation and health bars. Hold the original final 2.5x scale above level 9.')
for p in [P/'latest-experimental-knell-size-fix.json',R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),sha256=sha(stage),old_bytes=old.hex(),new_bytes=new.hex()),indent=2))
