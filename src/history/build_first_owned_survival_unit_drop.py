"""Reserve Survival's first unit-drop choice for a fielded eligible unit.

Reuse UnitFirstRand twice: owned-only for one choice, then its original filter
for the remaining choices. Its HasSet.Contains result is inverted only when
the active UnitFirstRand invocation returns to the owned draw's call site.
There is no mutable mode flag, cloned native method or change to its EH data.
The existing caller still adds exclusions and performs the normal fallback.
"""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,struct,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(source)=='76f55a2bbeac97a5e9a50c5723d8bfb9cbf82e98ec564dd78a971d20f578d05c'
preserved={str(p):sha(p.read_bytes()) for p in [ROOT/'Mechabellum_Data/level0',OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv']}
assert preserved[str(ROOT/'Mechabellum_Data/level0')]=='49ffe93a829adfd6f294d8d0ff9aaa88b30fa255ea04043e769618940cd07ac9'
pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase
ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
last=pe.sections[-1]
align=lambda n,a:(n+a-1)//a*a
assert len(source)==last.PointerToRawData+last.SizeOfRawData
CODE=align(last.VirtualAddress+last.SizeOfRawData,0x1000)
raw_code=last.PointerToRawData+CODE-last.VirtualAddress
SLOT=CODE;FILTER=CODE+0x500;UNWIND=CODE+0xa00
assert pe.get_data(0x1d2b506,5).hex()=='e825240000'
assert pe.get_data(0x1d2df95,5).hex()=='e886d971ff'
first_prolog=list(cs.disasm(pe.get_data(0x1d2d943,0x12),BASE+0x1d2d943))
assert sum(8 for i in first_prolog if i.mnemonic=='push')==0x38
assert first_prolog[-1].mnemonic=='sub' and first_prolog[-1].op_str=='rsp, 0xd0'
first_frame=0x38+0xd0
wrapper_frame=8*8+0x88
return_offset=first_frame+8+wrapper_frame
assert return_offset==0x1d8
add_range_ins=next(cs.disasm(pe.get_data(0x1d2b620,15),BASE+0x1d2b620))
add_range_ref=add_range_ins.address+add_range_ins.size+add_range_ins.operands[1].mem.disp-BASE
assert add_range_ref==0x3e810b8
functions={};blobs={}
def call(rva):return f'lea rax,[r15+{rva}]; call rax;'
def pro(rva):return f'''push r15; lea r15,[rip]; sub r15,{rva+9};
push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'''
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
tail=ep.removesuffix('ret;')
def assemble(name,rva,body):
    assembly=pro(rva)+body;code=bytes(ks.asm(assembly,addr=BASE+rva)[0]);assert len(code)<0x500
    blobs[rva]=code;functions[name]=dict(rva=rva,bytes=len(code),asm=assembly)
assemble('first_slot',SLOT,f'''
    mov rbx,rcx; mov ebp,edx; mov rsi,r8; mov edi,r9d;
    test edi,edi; jle original;
    mov rax,[rbx+0x10]; test rax,rax; jz original;
    mov rax,[rax+0x30]; test rax,rax; jz original;
    cmp dword ptr [rax+0x58],3; jne original;
    mov qword ptr [rsp+0x20],0;
    mov rcx,rbx; mov edx,ebp; mov r8,rsi; mov r9d,1;
    {call(0x1d2d930)}
    owned_return:
    mov r12,rax;
    mov r9d,edi; sub r9d,[r12+0x18]; jle done;
    mov qword ptr [rsp+0x20],0;
    mov rcx,rbx; mov edx,ebp; mov r8,rsi;
    {call(0x1d2d930)}
    mov rdx,rax; mov rcx,r12; mov r8,[r15+{add_range_ref}];
    {call(0x1535e80)}
    done: mov rax,r12; {ep}
    original:
    mov rcx,rbx; mov edx,ebp; mov r8,rsi; mov r9d,edi;
    {tail} jmp {BASE+0x1d2d930};
''')
instructions=list(cs.disasm(blobs[SLOT],BASE+SLOT))
first_calls=[i for j,i in enumerate(instructions) if i.mnemonic=='call' and i.op_str=='rax'
             and instructions[j-1].mnemonic=='lea' and instructions[j-1].operands[1].mem.disp==0x1d2d930]
assert len(first_calls)==2
owned_return=first_calls[0].address+first_calls[0].size-BASE
assemble('ownership_filter',FILTER,f'''
    {call(0x144b920)}
    mov ebx,eax;
    lea rax,[r15+{owned_return}];
    cmp [rsp+{return_offset}],rax; jne done;
    xor bl,1;
    done: mov eax,ebx; {ep}
''')
payload=bytearray(0x1000)
for rva,b in blobs.items():payload[rva-CODE:rva-CODE+len(b)]=b
runtime_new=[];unwind_at=UNWIND-CODE
regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
for name,f in functions.items():
    uc=[]
    for ins in cs.disasm(blobs[f['rva']],BASE+f['rva']):
        end=ins.address+ins.size-BASE-f['rva']
        if ins.mnemonic=='push':uc.append((end,regs[ins.op_str]<<4))
        if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':
            uc.append((end,1,0x88//8));pro_end=end;break
    codes=b''
    for c in reversed(uc):
        codes+=bytes(c[:2])
        if len(c)==3:codes+=struct.pack('<H',c[2])
    unwind=bytes([1,pro_end,len(codes)//2,0])+codes
    unwind+=b'\0'*(-len(unwind)%4)
    payload[unwind_at:unwind_at+len(unwind)]=unwind
    f['unwind_rva']=CODE+unwind_at
    runtime_new.append((f['rva'],f['rva']+f['bytes'],f['unwind_rva']))
    unwind_at+=len(unwind)
assert unwind_at<=0x1000
directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_runtime=list(struct.iter_unpack('<III',pe.get_data(directory.VirtualAddress,directory.Size)))
runtime=sorted(old_runtime+runtime_new)
pdata=b''.join(struct.pack('<III',*r) for r in runtime)
pdata_rva=CODE+len(payload);payload.extend(pdata)
payload_vsize=len(payload);payload.extend(b'\0'*(-len(payload)%pe.OPTIONAL_HEADER.FileAlignment))
modified=bytearray(source)
modified.extend(bytes(raw_code-len(modified)));modified.extend(payload)
hooks=[]
for rva,target in [(0x1d2b506,SLOT),(0x1d2df95,FILTER)]:
    off=pe.get_offset_from_rva(rva)
    hooks.append(dict(rva=rva,stolen=source[off:off+5].hex(),target=target))
    code=bytes(ks.asm(f'call {BASE+target}',addr=BASE+rva)[0]);assert len(code)==5
    modified[off:off+5]=code
new_vsize=CODE-last.VirtualAddress+payload_vsize
new_rawsize=raw_code-last.PointerToRawData+len(payload)
struct.pack_into('<I',modified,last.get_field_absolute_offset('Misc_VirtualSize'),new_vsize)
struct.pack_into('<I',modified,last.get_field_absolute_offset('SizeOfRawData'),new_rawsize)
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(last.VirtualAddress+new_vsize,0x1000))
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+len(payload))
struct.pack_into('<II',modified,directory.get_file_offset(),pdata_rva,len(pdata))
allowed=set()
for h in hooks:
    off=pe.get_offset_from_rva(h['rva']);allowed.update(range(off,off+5))
for start,size in [(last.get_field_absolute_offset('Misc_VirtualSize'),4),(last.get_field_absolute_offset('SizeOfRawData'),4),
    (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),4),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),4),(directory.get_file_offset(),8)]:allowed.update(range(start,start+size))
assert all(a==b or n in allowed for n,(a,b) in enumerate(zip(source,modified)))
check=pefile.PE(data=bytes(modified))
assert all(check.get_data(rva,len(b))==b for rva,b in blobs.items())
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==runtime
assert set(old_runtime).issubset(set(runtime))
# Original first-pass exception handler info stays at its original address.
assert next(r for r in old_runtime if r[0]==0x1d2d930) in runtime
assert all(sha(Path(p).read_bytes())==h for p,h in preserved.items())
assert (ROOT/'GameAssembly.dll').read_bytes()==source
run=OUT/'first-owned-survival-unit-drop'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for kind,data in [('backup',source),('staged',modified)]:
    p=run/kind/'GameAssembly.dll';p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
m=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,scope='Survival solo and co-op unit-drop offers only',
    files=[dict(relative_path='GameAssembly.dll',source=str(ROOT/'GameAssembly.dll'),backup=str(run/'backup/GameAssembly.dll'),staged=str(run/'staged/GameAssembly.dll'),original_sha256=sha(source),modified_sha256=sha(modified))],
    functions=functions,hooks=hooks,code_rva=CODE,owned_return_rva=owned_return,first_pass_frame_bytes=first_frame,
    caller_return_stack_offset=return_offset,add_range_method_rva=add_range_ref,preserved_files=preserved,
    validation=dict(existing_bytes_preserved_except_two_hooks_and_pe_headers=True,existing_runtime_entries_preserved=len(old_runtime),
        original_first_pass_exception_handler_preserved=True,no_mutable_draw_mode_state=True),
    behavior='For Survival, run the existing first pass once with its ownership test inverted and maximum count 1. Append an ordinary first pass for all remaining slots. The stock caller adds duplicate-type exclusions and runs its ordinary fallback. No owned candidate produces the ordinary full set. Other modes use the original call.')
for p in [run/'manifest.json',OUT/'latest-first-owned-survival-unit-drop.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(run/'disassembly.txt').write_text('\n\n'.join(name+'\n'+'\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(blobs[f['rva']],BASE+f['rva'])) for name,f in functions.items()),encoding='utf8')
print(json.dumps({k:v for k,v in m.items() if k!='functions'},indent=2))
