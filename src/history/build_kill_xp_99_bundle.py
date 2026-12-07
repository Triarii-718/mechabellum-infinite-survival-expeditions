from pathlib import Path
from datetime import datetime,timezone
import json,struct,hashlib,copy,shutil,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone,UnityPy
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
ptr=P/'latest-solo-opening-fixes.json';old=json.loads(ptr.read_text());assert not old['installed'];G=Path(old['game_path']);R=P/'kill-xp-99-complete-bundle'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
sha=lambda x:hashlib.sha256(x).hexdigest();m=copy.deepcopy(old);m.update(run=str(R),previous_staged_manifest=str(Path(old['run'])/'manifest.json'),installed=False,in_game_tested=False)
for f in m['files']:
 assert sha(Path(f['source']).read_bytes())==sha(Path(f['backup']).read_bytes())==f['original_sha256'];assert sha(Path(f['staged']).read_bytes())==f['modified_sha256']
 oldstage=f['staged'];backup=R/'backup'/f['relative_path'];backup.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f['source'],backup);assert sha(backup.read_bytes())==f['original_sha256']
 stage=R/'staged'/f['relative_path'];stage.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(oldstage,stage);f.update(backup=str(backup),staged=str(stage))
assert all(sha(Path(p).read_bytes())==h for p,h in m['preserved_files'].items())
v=json.loads((P/'latest-version-port.json').read_text());e=UnityPy.load(str(Path(m['files'][1]['staged'])));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
g=Gen(a.unity_version,generator='AssetStudio');g.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=g
cfg=a.objects[168].read_typetree();rows=cfg['mechExpDatas'];assert len(rows)==101 and len({x['id'] for x in rows})==101
progress=[]
for row in rows:
 first=[row['lootExpLv'+str(n)] for n in range(1,10)];base=first[0];assert first==[base*(2*n-1) for n in range(1,10)]
 vals=[base*(2*n-1) for n in range(1,100)];assert vals[:9]==first and all(0<=x<2**31 for x in vals)
 progress.append(dict(id=row['id'],base_kill_xp=base,levels=vals))
(R/'kill-xp-tables-1-99.json').write_text(json.dumps(progress,indent=2),encoding='utf8')
f=m['files'][0];source=Path(f['staged']).read_bytes();pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase;cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True;ks=Ks(KS_ARCH_X86,KS_MODE_64);align=lambda n,a:(n+a-1)//a*a
last=pe.sections[-1];assert last.Characteristics&0x20000000 and last.PointerToRawData+last.SizeOfRawData==len(source)
CODE=align(last.VirtualAddress+last.Misc_VirtualSize,0x1000);UNWIND=CODE+0x400;HOOK=0x1c86ad5
assert pe.get_data(HOOK,7)==bytes.fromhex('488b8bb8000000')
z=next(cs.disasm(pe.get_data(0x1c86a88,15),0x1c86a88));SLOT=z.address+z.size+z.operands[1].mem.disp
pro=f'push r15; lea r15,[rip]; sub r15,{CODE+9}; push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
asm=pro+f'''
 mov rdi,rbx; mov rsi,[rdi+0xb0]; test rsi,rsi; jz done; cmp dword ptr [rsi+0x18],9; jne done;
 mov r13d,[rdi+0x28]; mov r12d,9;
 again: mov edx,r12d; add edx,edx; inc edx; imul edx,r13d;
 inc dword ptr [rsi+0x1c]; mov r8,[rsi+0x10]; test r8,r8; jz done;
 movsxd r9,dword ptr [rsi+0x18]; cmp r9d,[r8+0x18]; jb fast;
 mov rax,[r15+{SLOT}]; mov rax,[rax+0x20]; mov r8,[rax+0xc0]; mov r8,[r8+0x70];
 mov rcx,rsi; lea rax,[r15+0x157eee0]; call rax; jmp next;
 fast: lea eax,[r9+1]; mov [rsi+0x18],eax; mov [r8+r9*4+0x20],edx;
 next: inc r12d; cmp r12d,99; jl again;
 done: mov rcx,[rdi+0xb8]; {ep}
'''
code=bytes(ks.asm(asm,addr=BASE+CODE)[0]);assert len(code)<0x400
regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15};uw=[];proend=0
for z in cs.disasm(code,BASE+CODE):
 end=z.address+z.size-BASE-CODE
 if z.mnemonic=='push':uw.append(bytes([end,regs[z.op_str]<<4]))
 if z.mnemonic=='sub' and z.op_str=='rsp, 0x88':uw.append(bytes([end,1])+struct.pack('<H',17));proend=end;break
packed=b''.join(reversed(uw));ui=bytes([1,proend,len(packed)//2,0])+packed;ui+=bytes(-len(ui)%4)
payload=bytearray(0x500);payload[:len(code)]=code;payload[0x400:0x400+len(ui)]=ui
b=bytearray(source);rawat=last.PointerToRawData+CODE-last.VirtualAddress;assert rawat>=len(b);b.extend(bytes(rawat-len(b)));b.extend(payload);b.extend(bytes(-len(b)%pe.OPTIONAL_HEADER.FileAlignment));edits=[]
def edit(o,new,label,rva=None):
 pre=bytes(b[o:o+len(new)]);b[o:o+len(new)]=new;edits.append(dict(offset=o,rva=rva,before=pre.hex(),after=new.hex(),label=label))
edit(pe.get_offset_from_rva(HOOK),bytes(ks.asm(f'call {BASE+CODE}',addr=BASE+HOOK)[0])+b'\x90\x90','Append levels 10–99 to each initialized kill-XP table',HOOK)
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];rt=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));assert CODE>rt[-1][0];rt.append((CODE,CODE+len(code),UNWIND));raw=b''.join(struct.pack('<III',*x) for x in rt);off=pe.get_offset_from_rva(d.VirtualAddress);assert not any(b[off+d.Size:off+len(raw)]) and off+len(raw)<rawat
edit(off,raw,'Retain all runtime entries and add XP-table initializer',d.VirtualAddress);edit(d.get_file_offset()+4,struct.pack('<I',len(raw)),'Runtime directory size')
vsize=CODE-last.VirtualAddress+len(payload);rawsize=len(b)-last.PointerToRawData
for off,val,label in [(last.get_field_absolute_offset('Misc_VirtualSize'),vsize,'Extended executable virtual size'),(last.get_field_absolute_offset('SizeOfRawData'),rawsize,'Extended executable raw size'),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(last.VirtualAddress+vsize,pe.OPTIONAL_HEADER.SectionAlignment),'Extended image size'),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+rawsize-last.SizeOfRawData,'Extended code size')]:edit(off,struct.pack('<I',val),label)
rev=bytearray(b)
for x in reversed(edits):o=x['offset'];rev[o:o+len(bytes.fromhex(x['before']))]=bytes.fromhex(x['before'])
assert rev[:len(source)]==source and all(x==0 for x in rev[len(source):rawat]);check=pefile.PE(data=bytes(b));assert list(struct.iter_unpack('<III',check.get_data(d.VirtualAddress,len(raw))))==rt
# Kill-XP lookup and promotion/score/cost getters remain byte-identical.
for r,n in [(0x1c865a0,192),(0x1c86730,32),(0x1c85f60,64),(0x1c86680,6),(0x1e0baa0,576)]:assert check.get_data(r,n)==pe.get_data(r,n)
Path(f['staged']).write_bytes(b);f['modified_sha256']=sha(b)
m['xp_extension']=dict(function=dict(rva=CODE,bytes=len(code),asm=asm,unwind_rva=UNWIND),hook_rva=HOOK,add_resize_rva=0x157eee0,list_add_method_slot_rva=SLOT,unit_rows=101,table_levels=99,first_nine_unchanged=True,formula='XP1 * (2 * displayed defeated-unit level - 1)',scope='Every unit XP row, all modes, players and enemies',source_dll_bytes=len(source),payload_raw_offset=rawat,edits=edits,table_file=str(R/'kill-xp-tables-1-99.json'),original_xp_lookup_unchanged=True,other_xp_arrays_unchanged=True)
m['fixes'].append('Extend all 101 runtime kill-XP tables from 9 to 99 entries using the existing linear pattern; stock lookup/sharing/recipient limits remain.')
m['validation']=dict(build_passed=True,first_nine_kill_xp_entries_unchanged=True,all_101_rows_checked=True,native_inverse_verified=True,prior_staged_files_preserved=True,in_game_tested=False)
m['scope']='Complete bundle: 99-level kill-XP tables for every unit, plus all previously staged solo Survival fixes and the 11-unit Mountain AA swap.'
for p in [P/'latest-complete-survival-bundle.json',R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),kill_xp_rows=101,table_levels=99,dll_sha256=f['modified_sha256']),indent=2))
