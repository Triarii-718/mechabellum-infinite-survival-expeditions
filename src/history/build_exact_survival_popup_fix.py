from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,copy,sys
P=Path.cwd();sys.path.insert(0,'python-libs');import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
old=json.loads((P/'CURRENT-INSTALLED-MOD.json').read_text());assert old['installed'];sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
for f in old['files']:assert sha(f['source'])==f['modified_sha256']
assert all(sha(p)==h for p,h in old['preserved_files'].items())
R=P/'survival-rules-popup-fix'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True);src=Path(old['game_path'])/'GameAssembly.dll';source=src.read_bytes();backup=R/'backup/GameAssembly.dll';backup.parent.mkdir(parents=True);backup.write_bytes(source);assert backup.read_bytes()==source
pe=pefile.PE(data=source,fast_load=True);BASE=pe.OPTIONAL_HEADER.ImageBase;ks=Ks(KS_ARCH_X86,KS_MODE_64);HELP=old['code_rva']+0x6d00
asm='''cmp dword ptr [rcx+0x64],1; jne no; mov rax,[rcx+0x30]; test rax,rax; jz yes;
 cmp dword ptr [rax+0x58],3; jne yes; cmp dword ptr [rax+0x5c],0; je no;
 yes: mov eax,1; ret; no: xor eax,eax; ret;'''
code=bytes(ks.asm(asm,addr=BASE+HELP)[0]);assert len(code)<0x100 and pe.get_data(HELP,len(code))==bytes(len(code))
b=bytearray(source);edits=[]
def write(r,new,label):
 o=pe.get_offset_from_rva(r);pre=bytes(b[o:o+len(new)]);b[o:o+len(new)]=new;edits.append(dict(rva=r,offset=o,before=pre.hex(),after=new.hex(),label=label))
# Exact typed method specification from current metadata: 146133, generic inst 12640.
assert pe.get_data(0x16ebd1c,5)==bytes.fromhex('e85f755f00');assert pe.get_data(0x16ebd59,5)==bytes.fromhex('e912dd31ff')
oldhook=pe.get_data(0x18d6170,5);assert oldhook[0]==0xe9 and 0x18d6175+int.from_bytes(oldhook[1:],'little',signed=True)==old['popup_functions']['guard']['rva']
write(0x18d6170,bytes.fromhex('4053555657'),'Restore original UI-manager overload; remove ineffective generic guard')
write(HELP,code,'Solo-specific predicate at the exact Survival introduction trigger')
write(0x16ebd1c,bytes(ks.asm(f'call {BASE+HELP}',addr=BASE+0x16ebd1c)[0]),'Skip DurabilityWindow only at solo Survival first-round trigger')
rev=bytearray(b)
for x in reversed(edits):o=x['offset'];rev[o:o+len(bytes.fromhex(x['before']))]=bytes.fromhex(x['before'])
assert rev==source
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True);stage.write_bytes(b)
m=copy.deepcopy(old);m.update(run=str(R),installed=False,in_game_tested=False,previous_manifest=str(Path(old['run'])/'manifest.json'),files=[dict(relative_path='GameAssembly.dll',source=str(src),backup=str(backup),staged=str(stage),original_sha256=sha(src),modified_sha256=sha(stage))],edits=edits)
for f in old['files']:
 if f['relative_path']!='GameAssembly.dll':m['preserved_files'][f['source']]=f['modified_sha256']
m['popup_fix']=dict(function=dict(rva=HELP,bytes=len(code),asm=asm),trigger_rva=0x16ebd1c,typed_popup_call_rva=0x16ebd59,popup_method_spec=146133,generic_instantiation=12640,typed_popup_metadata_slot=0x3e8b0a8,scope='Solo Survival only; co-op and other modes retain native first-round behavior',original_ui_manager_entry_restored=True,previous_wrong_overload='0x18d6170 async callback overload; typed call uses 0xa09a70')
m['validation']=dict(staging_passed=True,exact_diff_reversible=True,all_other_installed_files_preserved=True)
m['scope']='Fix the actual typed Survival durability-rules popup invocation for solo mode; restore the original unrelated UI-manager overload. All installed mods retained.'
for p in [P/'latest-survival-rules-popup-fix.json',R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),helper_bytes=len(code),edits=len(edits),game_unchanged=True),indent=2))
