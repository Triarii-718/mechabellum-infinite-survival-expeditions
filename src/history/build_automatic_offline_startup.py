from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,copy,sys
P=Path.cwd();sys.path.insert(0,'python-libs');import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
old=json.loads((P/'CURRENT-INSTALLED-MOD.json').read_text());sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
assert old['installed'];assert all(sha(f['source'])==f['modified_sha256'] for f in old['files']);assert all(sha(p)==h for p,h in old['preserved_files'].items())
G=Path(old['game_path']);R=P/'automatic-offline-startup'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');source=(G/'GameAssembly.dll').read_bytes();p=pefile.PE(data=source,fast_load=True);base=p.OPTIONAL_HEADER.ImageBase;r=0x1a99f41;before=p.get_data(r,5);assert before==bytes.fromhex('e81a97ffff');assert r+5+int.from_bytes(before[1:],'little',signed=True)==0x1a93660
backup=R/'backup/GameAssembly.dll';backup.parent.mkdir(parents=True);backup.write_bytes(source);assert backup.read_bytes()==source
new=bytes(Ks(KS_ARCH_X86,KS_MODE_64).asm(f'call {base+0x1a93ec0}',addr=base+r)[0]);b=bytearray(source);off=p.get_offset_from_rva(r);b[off:off+5]=new;assert all(a==c or off<=i<off+5 for i,(a,c) in enumerate(zip(source,b)))
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True);stage.write_bytes(b);m=copy.deepcopy(old);m.update(run=str(R),installed=False,in_game_tested=False,previous_manifest=str(Path(old['run'])/'manifest.json'),files=[dict(relative_path='GameAssembly.dll',source=str(G/'GameAssembly.dll'),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))],edits=[dict(rva=r,offset=off,before=before.hex(),after=new.hex(),label='Login startup: enter native offline mode instead of checking the server')])
m['automatic_offline_startup']=dict(coroutine_rva=0x1a99ef0,call_rva=r,old_target=0x1a93660,new_target=0x1a93ec0,native_offline_switch=0x1922a00,native_enter_game=0x1a93e00,scope='Startup and normal relogin through the login window; native offline entry for all game modes',windows_firewall_unchanged=True,does_not_claim_to_block_all_network_traffic=True)
m['scope']='Automatic native offline startup, preserving the complete existing offline mod bundle.';m['validation']=dict(staging_passed=True,only_single_call_target_changed=True,backup_verified=True,all_other_files_preserved=True)
for target in [P/'latest-automatic-offline-startup.json',R/'manifest.json']:target.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),changed_native_call=hex(r),offline_handler=hex(0x1a93ec0),game_unchanged=True),indent=2))
