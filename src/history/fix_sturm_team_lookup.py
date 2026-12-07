"""Fix Sturm's shared human-team guard, leaving the rest of the installed mod intact."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,struct,copy,shutil
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
pointer=P/'latest-sturm.json';old=json.loads(pointer.read_text());assert old['installed']
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
assert all(sha(f['source'])==f['modified_sha256'] for f in old['files'])
for p,h in old['preserved_files'].items():assert sha(p)==h
R=P/'sturm-fixes'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
src=Path(old['files'][0]['source']);backup=R/'backup/GameAssembly.dll';backup.parent.mkdir();shutil.copyfile(src,backup)
b=src.read_bytes();pe=pefile.PE(data=b);base=pe.OPTIONAL_HEADER.ImageBase;f=old['functions']['solo_human'];rva=f['rva']
assert pe.get_data(rva,f['bytes'])==bytes(Ks(KS_ARCH_X86,KS_MODE_64).asm(f['asm'],addr=base+rva)[0])
broken='mov rdx,[rax+0x40]; test rdx,rdx; jz no; cmp [rcx+0x140],rdx; jne no;'
correct='mov rax,[rax+0x88]; test rax,rax; jz no; '+broken
assert f['asm'].count(broken)==1
asm=f['asm'].replace(broken,correct);code=bytes(Ks(KS_ARCH_X86,KS_MODE_64).asm(asm,addr=base+rva)[0]);assert len(code)<0x1000
off=pe.get_offset_from_rva(rva);assert b[off+f['bytes']:off+len(code)]==bytes(len(code)-f['bytes'])
# Verify the current Match accessor independently: it returns gameplayController at +0x88.
assert pe.get_data(0x4d3e40,8)==bytes.fromhex('488b8188000000c3')
new=bytearray(b);new[off:off+len(code)]=code;allowed=set(range(off,off+len(code)))
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];entries=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));entry=next(j for j,x in enumerate(entries) if x[0]==rva)
assert entries[entry][1]==rva+f['bytes'] and entries[entry][2]==f['unwind_rva']
endoff=pe.get_offset_from_rva(d.VirtualAddress)+entry*12+4;struct.pack_into('<I',new,endoff,rva+len(code));allowed.update(range(endoff,endoff+4))
assert all(a==c or j in allowed for j,(a,c) in enumerate(zip(b,new))) and len(b)==len(new)
newpe=pefile.PE(data=bytes(new));assert newpe.get_data(rva,len(code))==code
newentries=list(struct.iter_unpack('<III',newpe.get_data(d.VirtualAddress,d.Size)));assert len(newentries)==len(entries)
assert all(a==c for j,(a,c) in enumerate(zip(entries,newentries)) if j!=entry)
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir();stage.write_bytes(new)
m=copy.deepcopy(old);m.update(run=str(R),installed=False,in_game_tested=False,revision=2,
 fix='Resolve mainTeam through Match.gameplayController (+0x88), then SurviveGameplayController.mainTeam (+0x40). Match+0x40 is roundRandom.',
 previous_sturm_manifest=str(Path(old['run'])/'manifest.json'))
m.pop('installed_utc',None);m.pop('validation_report',None)
for item in old['files'][1:]:m['preserved_files'][item['source']]=item['modified_sha256']
m['files']=[dict(relative_path='GameAssembly.dll',source=str(src),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))]
m['functions']['solo_human'].update(asm=asm,bytes=len(code))
m['validation'].update(only_team_guard_and_its_unwind_end_changed=True,independent_native_gameplay_accessor_verified=True)
shutil.copyfile(Path(old['run'])/'config-after.json',R/'config-after.json')
for path in [R/'manifest.json',pointer]:path.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(run=str(R),staged_dll_sha256=sha(stage),previous_dll_sha256=sha(backup),helper_bytes=len(code),assets_unchanged=True),indent=2))
