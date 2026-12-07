from pathlib import Path
from datetime import datetime,timezone
import json,struct,hashlib,copy,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'));import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
pointer=P/'latest-solo-opening-fixes.json';m=json.loads(pointer.read_text());assert not m['installed'];R=Path(m['run']);f=m['files'][0];source=Path(f['staged']).read_bytes();assert hashlib.sha256(source).hexdigest()==f['modified_sha256'];pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase;C=m['code_rva'];b=bytearray(source);ks=Ks(KS_ARCH_X86,KS_MODE_64);edits=[]
def write(r,data,label):
 o=pe.get_offset_from_rva(r);before=bytes(b[o:o+len(data)]);b[o:o+len(data)]=data;edits.append(dict(offset=o,rva=r,before=before.hex(),after=data.hex(),label=label))
A=dict(cap_rsi=C+0x6800,cap_rdi=C+0x6900,max_rsi=C+0x6a00,max_rdi=C+0x6b00)
functions={};unwind=C+0x6c00;rtnew=[]
for reg in ['rsi','rdi']:
 name='cap_'+reg;r=A[name]
 asm=f'''sub rsp,0x18; mov [rsp],r10; mov [rsp+8],r11; mov edx,98;
 mov r10,[{reg}+0x10]; test r10,r10; jz done; mov r11,[r10+0x30]; test r11,r11; jz done;
 cmp dword ptr [r11+0x58],3; jne done; cmp dword ptr [r11+0x5c],0; jne done;
 mov r11d,[r10+0x64]; cmp r11d,1; jl done; cmp r11d,100; jg done;
 lea edx,[r11+8]; cmp edx,98; jle done; mov edx,98;
 done: mov r10,[rsp]; mov r11,[rsp+8]; add rsp,0x18; ret;'''
 code=bytes(ks.asm(asm,addr=BASE+r)[0]);assert len(code)<0x100 and not any(pe.get_data(r,len(code)));write(r,code,'Wave cap internal index: min(98, round+8), solo Survival only')
 ui=bytes([1,4,1,0,4,0x22,0,0]);assert not any(pe.get_data(unwind,len(ui)));write(unwind,ui,'Cap helper stack unwind');rtnew.append((r,r+len(code),unwind));unwind+=8;functions[name]=dict(rva=r,bytes=len(code),asm=asm)
 name='max_'+reg;r=A[name]
 asm=f'''sub rsp,0x28; call {BASE+A['cap_'+reg]}; mov [rsp+0x20],edx; xor edx,edx;
 call {BASE+0x1c06730}; cmp eax,[rsp+0x20]; setge al; movzx eax,al; add rsp,0x28; ret;'''
 code=bytes(ks.asm(asm,addr=BASE+r)[0]);assert len(code)<0x100 and not any(pe.get_data(r,len(code)));write(r,code,'Use wave cap when retiring fully upgraded candidates')
 ui=bytes([1,4,1,0,4,0x42,0,0]);assert not any(pe.get_data(unwind,len(ui)));write(unwind,ui,'Predicate helper stack unwind');rtnew.append((r,r+len(code),unwind));unwind+=8;functions[name]=dict(rva=r,bytes=len(code),asm=asm)
for r,name in [(0x1ccf975,'cap_rsi'),(0x1ccfc2e,'cap_rdi')]:
 assert pe.get_data(r,5)==bytes.fromhex('ba62000000');write(r,bytes(ks.asm(f'call {BASE+A[name]}',addr=BASE+r)[0]),'Replace global ceiling with wave-aware batch ceiling')
for r,name in [(0x1ccfa28,'max_rsi'),(0x1ccfce7,'max_rdi')]:
 original=pe.get_data(r,5);assert original[0]==0xe8 and r+5+struct.unpack_from('<i',original,1)[0]==0x1c06d30
 write(r,bytes(ks.asm(f'call {BASE+A[name]}',addr=BASE+r)[0]),'Retire candidate at per-wave ceiling')
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];rt=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));newrt=sorted(rt+rtnew);raw=b''.join(struct.pack('<III',*x) for x in newrt);o=pe.get_offset_from_rva(d.VirtualAddress);assert o+len(raw)<=len(b) and not any(b[o+d.Size:o+len(raw)]);write(d.VirtualAddress,raw,'Preserve existing unwind entries; add wave cap helpers')
for off,data,label in [(d.get_file_offset()+4,struct.pack('<I',len(raw)),'Runtime directory size'),(pe.sections[-1].get_field_absolute_offset('Misc_VirtualSize'),struct.pack('<I',max(pe.sections[-1].Misc_VirtualSize,d.VirtualAddress+len(raw)-pe.sections[-1].VirtualAddress)),'Runtime virtual extent')]:
 before=bytes(b[off:off+len(data)]);b[off:off+len(data)]=data;edits.append(dict(offset=off,before=before.hex(),after=data.hex(),label=label))
rev=bytearray(b)
for e in reversed(edits):o=e['offset'];rev[o:o+len(bytes.fromhex(e['before']))]=bytes.fromhex(e['before'])
assert rev==source;check=pefile.PE(data=bytes(b));assert len(check.DIRECTORY_ENTRY_EXCEPTION)==len(newrt)
Path(f['staged']).write_bytes(b);f['modified_sha256']=hashlib.sha256(b).hexdigest();m['edits']+=edits;m['wave_cap_functions']=functions;m['wave_cap_edits']=edits;m['wave_level_cap']=dict(scope='Solo Survival enemy UpgradeLevel budget allocation',formula='min(99, 9 + current wave)',internal_index='min(98, 8 + Match.RoundCount)',round_is_one_based=True,player_promotions_unchanged=True,coop_unchanged=True,budgets_unchanged=True,existing_over_cap_units_not_downgraded=True)
m['fixes'].append('Solo Survival enemy wave upgrades capped at displayed level min(99,9+wave); capped squads retire from candidates so remaining budget can go to other squads.')
m['validation']['wave_cap_native_diff_reversible']=True
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),formula=m['wave_level_cap']['formula'],dll_sha256=f['modified_sha256']),indent=2))
