"""Make the already-owned first Survival slot uniform by unit type, then package.

Only the random-index call inside UnitFirstRand is redirected. The wrapper uses
the existing owned-draw return address as its context marker. All ordinary
first-pass calls tail-call the original RNG with their original arguments.
"""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,struct,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b):return hashlib.sha256(b).hexdigest()
prior=json.loads((OUT/'latest-first-owned-survival-unit-drop.json').read_text(encoding='utf-8-sig'))
assert prior['installed']
source=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(source)==prior['files'][0]['modified_sha256']=='e2b0e000adf4f453d633393327f3cd4e756f676777a0fda1483def71593453f5'
preserved={p:sha(Path(p).read_bytes()) for p in prior['preserved_files']}
assert preserved==prior['preserved_files']
pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase
ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
last=pe.sections[-1];align=lambda n,a:(n+a-1)//a*a
assert len(source)==last.PointerToRawData+last.SizeOfRawData
CODE=align(last.VirtualAddress+last.SizeOfRawData,0x1000)
HOOK=0x1d2e183;RNG=0x1efaf20;UNWIND=CODE+0x800
old_call=bytes(ks.asm(f'call {BASE+RNG}',addr=BASE+HOOK)[0])
assert pe.get_data(HOOK,5)==old_call
return_offset=prior['caller_return_stack_offset'];assert return_offset==0x1d8
owned_return=prior['owned_return_rva']
pro=f'''push r15; lea r15,[rip]; sub r15,{CODE+9};
push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'''
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
tail=ep.removesuffix('ret;')
def draw():return f'mov rcx,rbx; xor edx,edx; xor r9d,r9d; lea rax,[r15+{RNG}]; call rax;'
assembly=pro+f'''
    lea rax,[r15+{owned_return}]; cmp [rsp+{return_offset}],rax; jne original;
    mov rbx,rcx; mov ebp,r8d; mov rsi,[rdi+0x10]; add rsi,0x20;
    xor r12d,r12d; xor r13d,r13d;
    count_types:
    cmp r13d,ebp; jge draw_type;
    lea eax,[r13+r13*2]; mov r10d,[rsi+rax*4+8]; xor r14d,r14d;
    count_earlier:
    cmp r14d,r13d; jge new_type;
    lea eax,[r14+r14*2]; cmp [rsi+rax*4+8],r10d; je counted;
    inc r14d; jmp count_earlier;
    new_type: inc r12d;
    counted: inc r13d; jmp count_types;
    draw_type:
    mov r8d,r12d; {draw()}
    mov r14d,eax; xor r13d,r13d;
    find_type:
    lea eax,[r13+r13*2]; mov r10d,[rsi+rax*4+8]; xor r11d,r11d;
    find_earlier:
    cmp r11d,r13d; jge found_unique;
    lea eax,[r11+r11*2]; cmp [rsi+rax*4+8],r10d; je next_type;
    inc r11d; jmp find_earlier;
    found_unique:
    test r14d,r14d; jz have_type;
    dec r14d;
    next_type: inc r13d; jmp find_type;
    have_type:
    mov r12d,r10d; xor r13d,r13d; xor r14d,r14d;
    count_packages:
    cmp r13d,ebp; jge draw_package;
    lea eax,[r13+r13*2]; cmp [rsi+rax*4+8],r12d; jne count_next;
    inc r14d;
    count_next: inc r13d; jmp count_packages;
    draw_package:
    mov r8d,r14d; {draw()}
    mov r14d,eax; xor r13d,r13d;
    find_package:
    lea eax,[r13+r13*2]; cmp [rsi+rax*4+8],r12d; jne next_package;
    test r14d,r14d; jz found;
    dec r14d;
    next_package: inc r13d; jmp find_package;
    found: mov eax,r13d; {ep}
    original: {tail} jmp {BASE+RNG};
'''
code=bytes(ks.asm(assembly,addr=BASE+CODE)[0]);assert len(code)<0x800
# The native picker calls only with a nonempty filtered list. No allocations,
# list edits or fixed-size type buffers are introduced by this wrapper.
payload=bytearray(0x1000);payload[:len(code)]=code
regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
uc=[]
for ins in cs.disasm(code,BASE+CODE):
 end=ins.address+ins.size-BASE-CODE
 if ins.mnemonic=='push':uc.append((end,regs[ins.op_str]<<4))
 if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':uc.append((end,1,0x88//8));pro_end=end;break
codes=b''
for entry in reversed(uc):
 codes+=bytes(entry[:2])
 if len(entry)==3:codes+=struct.pack('<H',entry[2])
unwind=bytes([1,pro_end,len(codes)//2,0])+codes
unwind+=b'\0'*(-len(unwind)%4)
payload[0x800:0x800+len(unwind)]=unwind
directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_runtime=list(struct.iter_unpack('<III',pe.get_data(directory.VirtualAddress,directory.Size)))
runtime=sorted(old_runtime+[(CODE,CODE+len(code),UNWIND)])
pdata=b''.join(struct.pack('<III',*x) for x in runtime)
pdata_rva=CODE+len(payload);payload.extend(pdata);payload_vsize=len(payload)
payload.extend(b'\0'*(-len(payload)%pe.OPTIONAL_HEADER.FileAlignment))
raw_code=last.PointerToRawData+CODE-last.VirtualAddress
modified=bytearray(source);modified.extend(bytes(raw_code-len(modified)));modified.extend(payload)
off=pe.get_offset_from_rva(HOOK)
new_call=bytes(ks.asm(f'call {BASE+CODE}',addr=BASE+HOOK)[0]);assert len(new_call)==5
modified[off:off+5]=new_call
changes=[(last.get_field_absolute_offset('Misc_VirtualSize'),4),(last.get_field_absolute_offset('SizeOfRawData'),4),
 (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),4),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),4),(directory.get_file_offset(),8)]
new_vsize=CODE-last.VirtualAddress+payload_vsize
for offset,value in [(changes[0][0],new_vsize),(changes[1][0],raw_code-last.PointerToRawData+len(payload)),
 (changes[2][0],align(last.VirtualAddress+new_vsize,0x1000)),(changes[3][0],pe.OPTIONAL_HEADER.SizeOfCode+len(payload))]:struct.pack_into('<I',modified,offset,value)
struct.pack_into('<II',modified,directory.get_file_offset(),pdata_rva,len(pdata))
allowed=set(range(off,off+5))
for offset,size in changes:allowed.update(range(offset,offset+size))
assert all(a==b or j in allowed for j,(a,b) in enumerate(zip(source,modified)))
check=pefile.PE(data=bytes(modified))
assert check.get_data(CODE,len(code))==code
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==runtime
assert (ROOT/'GameAssembly.dll').read_bytes()==source
assert all(sha(Path(p).read_bytes())==h for p,h in preserved.items())
run=OUT/'equal-type-first-survival-unit-drop'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for kind,data in [('backup',source),('staged',modified)]:
 path=run/kind/'GameAssembly.dll';path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
m=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,scope=prior['scope'],
 files=[dict(relative_path='GameAssembly.dll',source=str(ROOT/'GameAssembly.dll'),backup=str(run/'backup/GameAssembly.dll'),staged=str(run/'staged/GameAssembly.dll'),original_sha256=sha(source),modified_sha256=sha(modified))],
 functions=dict(equal_type_picker=dict(rva=CODE,bytes=len(code),unwind_rva=UNWIND,asm=assembly)),
 hooks=[dict(rva=HOOK,stolen=old_call.hex(),target=CODE)],first_slot_hooks=prior['hooks'],
 owned_return_rva=owned_return,caller_return_stack_offset=return_offset,add_range_method_rva=prior['add_range_method_rva'],
 preserved_files=preserved,prior_manifest=str(OUT/'latest-first-owned-survival-unit-drop.json'),
 behavior='Only the owned first-slot draw chooses uniformly among distinct eligible unit IDs, then uniformly among packages of that unit. Normal draws use the original RNG. Pool eligibility, exclusions, fallback and the other slots are unchanged.',
 validation=dict(existing_bytes_preserved_except_one_rng_call_and_pe_headers=True,existing_runtime_entries_preserved=len(old_runtime),original_first_pass_exception_handler_preserved=True,no_mutable_draw_mode_state=True,no_candidate_list_edits_or_new_allocations=True))
for path in [run/'manifest.json',OUT/'latest-equal-type-first-survival-unit-drop.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
(run/'disassembly.txt').write_text('\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(code,BASE+CODE)),encoding='utf8')
print(json.dumps(dict(run=str(run),dll_sha256=sha(modified),picker_bytes=len(code)),indent=2))
