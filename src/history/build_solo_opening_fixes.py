from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,struct,sys,copy
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone,UnityPy
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
old=json.loads((P/'latest-opening-reroll-and-sturm.json').read_text());v=json.loads((P/'latest-version-port.json').read_text());root=Path(old['game_path']);R=P/'solo-opening-fixes'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
m=copy.deepcopy(old);m.update(run=str(R),installed=False,in_game_tested=False,previous_manifest=str(Path(old['run'])/'manifest.json'),files=[],fixes=[],edits=[])
for f in old['files']:
 b=Path(f['source']).read_bytes();assert sha(b)==f['modified_sha256']
 if f['relative_path']=='Mechabellum_Data/resources.assets':m['preserved_files'][f['source']]=sha(b);continue
 backup=R/'backup'/f['relative_path'];backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(b);assert backup.read_bytes()==b
 staged=R/'staged'/f['relative_path'];staged.parent.mkdir(parents=True,exist_ok=True)
 m['files'].append(dict(relative_path=f['relative_path'],source=f['source'],backup=str(backup),staged=str(staged),original_sha256=sha(b)))
f=m['files'][0];source=Path(f['backup']).read_bytes();b=bytearray(source);pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase;ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
edits=[]
def write(rva,data,label):
 off=pe.get_offset_from_rva(rva);before=bytes(b[off:off+len(data)]);b[off:off+len(data)]=data;edits.append(dict(offset=off,rva=rva,before=before.hex(),after=data.hex(),label=label))
fn=m['functions']['player'];asm=fn['asm'];assert asm.count('mov rbx,[rax+0x98]')==1
asm=asm.replace('mov rbx,[rax+0x98]','mov rcx,rax; lea rax,[r15+0x4da8f0]; call rax; mov rbx,rax')
code=bytes(ks.asm(asm,addr=BASE+fn['rva'])[0]);assert len(code)<0x600
assert pe.get_data(fn['rva'],fn['bytes'])==bytes(ks.asm(fn['asm'],addr=BASE+fn['rva'])[0]);assert not any(pe.get_data(fn['rva']+fn['bytes'],len(code)-fn['bytes']))
write(fn['rva'],code,'Opening uses native MatchClient.GetLocalPlayerController');fn.update(asm=asm,bytes=len(code));m['fixes'].append('Opening local-player accessor corrected from factory field +0x98 to native getter (+0x100).')
CODE=m['code_rva'];WRAP=CODE+0x6000;TRAMP=CODE+0x6400;UNWIND=CODE+0x64e0;TARGET=0x18d6170
stolen=pe.get_data(TARGET,5);assert stolen==bytes.fromhex('4053555657')
z=next(cs.disasm(pe.get_data(0x1aba7aa,15),0x1aba7aa));SLOT=z.address+z.size+z.operands[1].mem.disp
SOLO=json.loads((P/'latest-sturm.json').read_text())['functions']['solo_human']['rva']
pro=f'push r15; lea r15,[rip]; sub r15,{WRAP+9}; push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15;'
call=lambda n:f'lea rax,[r15+{n}]; call rax;'
asm=pro+f'''
mov [rsp+0x40],rcx; mov [rsp+0x48],rdx; mov [rsp+0x50],r8; mov [rsp+0x58],r9;
cmp qword ptr [rsp+0xf0],0; jne normal;
test rdx,rdx; jz normal; mov rcx,rdx; {call(0x304590)} test rax,rax; jz normal;
mov r10,[rax+0x10]; test r10,r10; jz normal;
mov r11,0x{int.from_bytes(b'Durabili','little'):x}; cmp [r10],r11; jne normal;
mov r11,0x{int.from_bytes(b'tyWindow','little'):x}; cmp [r10+8],r11; jne normal; cmp byte ptr [r10+16],0; jne normal;
mov r10,[rax+0x18]; test r10,r10; jz normal;
mov r11,0x{int.from_bytes(b'GameRive','little'):x}; cmp [r10],r11; jne normal;
mov r11,0x{int.from_bytes(b'r.Client','little'):x}; cmp [r10+8],r11; jne normal; cmp byte ptr [r10+16],0; jne normal;
mov rax,[r15+{SLOT}]; test rax,rax; jz normal; mov rax,[rax+0xb8]; test rax,rax; jz normal;
mov rax,[rax]; test rax,rax; jz normal; mov rcx,[rax+0x40]; test rcx,rcx; jz normal;
{call(0x4da8f0)} test rax,rax; jz normal; mov rcx,rax; {call(SOLO)} test al,al; jz normal;
xor eax,eax; {ep} ret;
normal: mov rcx,[rsp+0x40]; mov rdx,[rsp+0x48]; mov r8,[rsp+0x50]; mov r9,[rsp+0x58]; lea rax,[r15+{TRAMP}]; {ep} jmp rax;
'''
code=bytes(ks.asm(asm,addr=BASE+WRAP)[0]);assert len(code)<0x400;assert pe.get_data(WRAP,len(code))==bytes(len(code));write(WRAP,code,'Solo Survival DurabilityWindow skip guard')
tramp=stolen+bytes(ks.asm(f'jmp {BASE+TARGET+5}',addr=BASE+TRAMP+5)[0]);assert not any(pe.get_data(TRAMP,len(tramp)));write(TRAMP,tramp,'Original UI window opener trampoline')
ui=bytes([1,5,4,0,5,0x70,4,0x60,3,0x50,2,0x30]);assert not any(pe.get_data(UNWIND,len(ui)));write(UNWIND,ui,'Window opener trampoline unwind')
write(TARGET,bytes(ks.asm(f'jmp {BASE+WRAP}',addr=BASE+TARGET)[0]),'Scoped rules-window entry hook')
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];rt=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));oldrt=rt[:];matches=[i for i,x in enumerate(rt) if x[0]==fn['rva']];assert len(matches)==1;i=matches[0];rt[i]=(fn['rva'],fn['rva']+fn['bytes'],rt[i][2])
rt+= [(WRAP,WRAP+len(code),fn['unwind_rva']),(TRAMP,TRAMP+len(tramp),UNWIND)];assert rt==sorted(rt)
raw=b''.join(struct.pack('<III',*x) for x in rt);at=pe.get_offset_from_rva(d.VirtualAddress);assert at+len(raw)<=len(b) and not any(b[at+d.Size:at+len(raw)]);write(d.VirtualAddress,raw,'Preserve runtime table; resize player and add popup helpers')
for off,data,label in [(d.get_file_offset()+4,struct.pack('<I',len(raw)),'Runtime directory size')]:
 before=bytes(b[off:off+len(data)]);b[off:off+len(data)]=data;edits.append(dict(offset=off,before=before.hex(),after=data.hex(),label=label))
last=pe.sections[-1];end=d.VirtualAddress+len(raw)-last.VirtualAddress
if end>last.Misc_VirtualSize:
 off=last.get_field_absolute_offset('Misc_VirtualSize');data=struct.pack('<I',end);before=bytes(b[off:off+4]);b[off:off+4]=data;edits.append(dict(offset=off,before=before.hex(),after=data.hex(),label='Runtime virtual extent'))
assert last.VirtualAddress+end<=pe.OPTIONAL_HEADER.SizeOfImage
check=pefile.PE(data=bytes(b));assert len(check.DIRECTORY_ENTRY_EXCEPTION)==len(rt);assert list(struct.iter_unpack('<III',check.get_data(d.VirtualAddress,len(raw))))==rt
# Exact reversibility proves no unrelated native bytes changed.
rev=bytearray(b)
for e in reversed(edits):o=e['offset'];rev[o:o+len(bytes.fromhex(e['before']))]=bytes.fromhex(e['before'])
assert rev==source
Path(f['staged']).write_bytes(b);f['modified_sha256']=sha(b)
m['popup_functions']={'guard':dict(rva=WRAP,bytes=len(code),asm=asm),'original':dict(rva=TRAMP,bytes=len(tramp))};m['popup_type_lookup_rva']=0x304590;m['battle_scene_slot_rva']=SLOT;m['edits']=edits
m['fixes'].append('Suppress only DurabilityWindow without callbacks in active solo Survival; all other windows/modes use original opener.')
# Only the solo Survival match health; preserve co-op completely.
f=m['files'][1];src=Path(f['backup']).read_bytes();e=UnityPy.load(str(f['backup']));a=next(x for x in e.files.values() if hasattr(x,'objects'))
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
g=Gen(a.unity_version,generator='AssetStudio');g.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=g;e.load_file(str(root/'Mechabellum_Data/globalgamemanagers.assets'))
original=a.objects[168].read_typetree();t=copy.deepcopy(original);row=next(x for x in t['matchSettings'] if x['id']==1051);assert row['reactorCores']==[40000];row['reactorCores']=[16000]
assert next(x for x in t['matchSettings'] if x['id']==2051)['reactorCores']==[30000,30000,1,1]
revert=copy.deepcopy(t);next(x for x in revert['matchSettings'] if x['id']==1051)['reactorCores']=[40000];assert revert==original
rawbefore={i:o.get_raw_data() for i,o in a.objects.items()};a.objects[168].save_typetree(t);out=a.save();Path(f['staged']).write_bytes(out);f['modified_sha256']=sha(out)
verify=UnityPy.load(str(f['staged']));verify.typetree_generator=g;verify.load_file(str(root/'Mechabellum_Data/globalgamemanagers.assets'));va=next(x for x in verify.files.values() if hasattr(x,'objects'));assert va.objects[168].read_typetree()==t;assert [i for i,o in va.objects.items() if o.get_raw_data()!=rawbefore[i]]==[168]
assert len(src)==len(out);m['health_change']=dict(mode='Solo Survival, all difficulties',original=4000,before=40000,after=16000,multiplier=4,coop_unchanged=[30000,30000,1,1]);m['fixes'].append('Solo Survival reactorCores 40000 -> 16000; all co-op settings unchanged.')
assert all(sha(Path(p).read_bytes())==h for p,h in m['preserved_files'].items());m['validation']=dict(staging_passed=True,native_diff_reversible=True,serialized_asset_roundtrip=True,only_solo_health_config_changed=True,coop_configuration_unchanged=True)
for path in [P/'latest-solo-opening-fixes.json',R/'manifest.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),health=m['health_change'],native_edits=len(edits)),indent=2))

