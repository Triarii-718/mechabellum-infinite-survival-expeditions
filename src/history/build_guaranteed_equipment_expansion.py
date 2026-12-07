"""Reserve one regular Survival choice for Equipment Expansion until selected."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,struct,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(source)=='b95b2a74df3acfe32de1ee06d13e635575a3434a87c3e3bd45c32fd2056546ff'
pe=pefile.PE(data=source,fast_load=True);base=pe.OPTIONAL_HEADER.ImageBase
section=pe.sections[-1];assert section.Name.rstrip(b'\0')==b'.mbfix'
stub_rva=section.VirtualAddress+0x80
hook_rva=0x1d2ad65;continuation=hook_rva+6;hook_off=pe.get_offset_from_rva(hook_rva)
stolen=source[hook_off:hook_off+6];assert stolen.hex()=='488bf84885c0'
name=b'ReinforcementRandomObject_Survive\0'
checks=''
for i in range(0,32,8):
    checks+=f'mov rdx, {int.from_bytes(name[i:i+8],"little")}; cmp qword ptr [rcx+{i}],rdx; jne done; '
checks+=f'cmp word ptr [rcx+32], {int.from_bytes(name[32:],"little")}; jne done; '
asm='''
push rax; push rcx; push rdx; push r8; push r9; push r10; push r11;
test rax,rax; jz done;
cmp dword ptr [rax+0x18],0; jle done;
mov rcx,[r14]; test rcx,rcx; jz done;
mov rcx,[rcx+0x10]; test rcx,rcx; jz done;
'''+checks+'''
mov r8,[rax+0x10]; test r8,r8; jz done;
mov ecx,[rax+0x18]; cmp ecx,[r8+0x18]; ja done;
xor edx,edx;
offered_loop:
cmp edx,ecx; jge offered_done;
cmp dword ptr [r8+rdx*4+0x20],10540; je done;
inc edx; jmp offered_loop;
offered_done:
mov rcx,[r14+0x30]; test rcx,rcx; jz done;
mov rcx,[rcx+0x10]; test rcx,rcx; jz done;
mov r9,[rcx+0x18]; test r9,r9; jz done;
mov ecx,[rcx+0x20]; test ecx,ecx; jle done;
cmp ecx,[r9+0x18]; ja done;
xor edx,edx;
entry_loop:
cmp edx,ecx; jge done;
lea r10,[rdx+rdx*2];
cmp dword ptr [r9+r10*8+0x20],0; jl next_entry;
mov r10,[r9+r10*8+0x30]; test r10,r10; jz next_entry;
mov r11,[r10+0x10]; test r11,r11; jz next_entry;
mov r10d,[r10+0x18]; cmp r10d,[r11+0x18]; ja next_entry;
xor eax,eax;
item_loop:
cmp eax,r10d; jge next_entry;
cmp dword ptr [r11+rax*4+0x20],10540; je force_item;
inc eax; jmp item_loop;
next_entry:
inc edx; jmp entry_loop;
force_item:
mov dword ptr [r8+0x20],10540;
done:
pop r11; pop r10; pop r9; pop r8; pop rdx; pop rcx; pop rax;
mov rdi,rax; test rax,rax;
'''+f'jmp {base+continuation}'
encoded,_=Ks(KS_ARCH_X86,KS_MODE_64).asm(asm,addr=base+stub_rva)
stub=bytes(encoded)
assert len(stub)<896
stub_off=section.PointerToRawData+0x80
assert source[stub_off:]==b'\0'*(len(source)-stub_off),'Existing section slack is not empty'

# Exercise the real assembled branch and collection walk, including dictionary holes.
cases=[]
def test_case(class_name,offered,pools,deleted=(),null_pool=False):
    u=Uc(UC_ARCH_X86,UC_MODE_64)
    u.mem_map(base+(stub_rva&~0xfff),0x1000);u.mem_write(base+stub_rva,stub)
    u.mem_map(base+(continuation&~0xfff),0x1000)
    u.mem_map(0x100000,0x20000);u.mem_map(0x200000,0x10000)
    obj=0x100000;klass=0x101000;name_at=0x102000;lst=0x103000;items=0x104000
    pool=0x105000;dictionary=0x106000;entries=0x107000
    def q(at,v):u.mem_write(at,struct.pack('<Q',v))
    def i(at,v):u.mem_write(at,struct.pack('<i',v))
    q(obj,klass);q(klass+0x10,name_at);u.mem_write(name_at,class_name.encode()+b'\0')
    q(lst+0x10,items);i(lst+0x18,len(offered));q(items+0x18,len(offered))
    for n,v in enumerate(offered):i(items+0x20+4*n,v)
    q(obj+0x30,0 if null_pool else pool);q(pool+0x10,dictionary);q(dictionary+0x18,entries)
    i(dictionary+0x20,len(pools));q(entries+0x18,len(pools))
    for n,values in enumerate(pools):
        ent=entries+0x20+24*n;pl=0x108000+n*0x200;pa=pl+0x100
        i(ent,-1 if n in deleted else n);i(ent+4,-1);i(ent+8,n+1);q(ent+16,pl)
        q(pl+0x10,pa);i(pl+0x18,len(values));q(pa+0x18,len(values))
        for j,v in enumerate(values):i(pa+0x20+4*j,v)
    initial={UC_X86_REG_RAX:lst,UC_X86_REG_RCX:0x111,UC_X86_REG_RDX:0x222,
        UC_X86_REG_R8:0x333,UC_X86_REG_R9:0x444,UC_X86_REG_R10:0x555,UC_X86_REG_R11:0x666,
        UC_X86_REG_R14:obj,UC_X86_REG_RSP:0x208000}
    for reg,v in initial.items():u.reg_write(reg,v)
    stop=[]
    def hook(uc,address,size,data):
        if address==base+continuation:stop.append(address);uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+stub_rva,0,count=10000)
    assert stop==[base+continuation]
    after=[struct.unpack('<i',u.mem_read(items+0x20+4*n,4))[0] for n in range(len(offered))]
    expected=offered.copy()
    available=any(10540 in vs for n,vs in enumerate(pools) if n not in deleted)
    if class_name=='ReinforcementRandomObject_Survive' and offered and 10540 not in offered and available and not null_pool:expected[0]=10540
    assert after==expected,(class_name,offered,pools,deleted,after,expected)
    assert all(u.reg_read(reg)==v for reg,v in initial.items())
    assert u.reg_read(UC_X86_REG_RDI)==lst
    cases.append(dict(class_name=class_name,offered=offered,pools=pools,deleted=list(deleted),null_pool=null_pool,result=after))
for cls in ['ReinforcementRandomObject_Survive','ReinforcementRandomObject_Normal','ReinforcementRandomObject_Asyn']:
    for offered in [[],[100],[100,200,300,400],[10540,200],[100,10540,300]]:
        for pools,deleted in [([],()),([[]],()),([[10540]],()),([[1],[5,10540,7]],()),([[10540],[3]],(0,)),([[1],[3]],())]:
            test_case(cls,offered,pools,deleted)
test_case('ReinforcementRandomObject_Survive',[1,2],[[10540]],null_pool=True)

modified=bytearray(source)
raw_size=((0x80+len(stub)+0x1ff)//0x200)*0x200
assert section.PointerToRawData+section.SizeOfRawData==len(source)
modified.extend(b'\0'*(raw_size-section.SizeOfRawData))
modified[stub_off:stub_off+len(stub)]=stub
modified[hook_off:hook_off+6]=b'\xe9'+struct.pack('<i',stub_rva-(hook_rva+5))+b'\x90'
header=section.get_file_offset()
struct.pack_into('<I',modified,header+8,0x80+len(stub))
struct.pack_into('<I',modified,header+16,raw_size)
check=pefile.PE(data=bytes(modified),fast_load=True)
assert check.get_data(stub_rva,len(stub))==stub
assert check.OPTIONAL_HEADER.SizeOfImage==pe.OPTIONAL_HEADER.SizeOfImage
allowed=set(range(hook_off,hook_off+6))|set(range(header+8,header+12))|set(range(header+16,header+20))|set(range(stub_off,stub_off+len(stub)))
assert all(a==b or n in allowed for n,(a,b) in enumerate(zip(source,modified)))
assert (ROOT/'GameAssembly.dll').read_bytes()==source
run=OUT/'guaranteed-equipment-expansion'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for kind,data in [('backup',source),('staged',modified)]:
    dest=run/kind/'GameAssembly.dll';dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
manifest=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
    files=[dict(relative_path='GameAssembly.dll',source=str(ROOT/'GameAssembly.dll'),backup=str(run/'backup/GameAssembly.dll'),staged=str(run/'staged/GameAssembly.dll'),original_sha256=sha(source),modified_sha256=sha(modified))],
    item_id=10540,scope='Survival solo/co-op regular reinforcement offers only',
    behavior='If the standard Equipment Expansion card remains in the run pool, reserve the first regular offer for it unless it is already offered. Original one-time pool removal stops the guarantee after selection.',
    validation=dict(machine_code_cases=len(cases),stub_bytes=len(stub),other_native_changes_preserved=True),hook_rva=hex(hook_rva),stub_rva=hex(stub_rva))
for path in [run/'manifest.json',OUT/'latest-guaranteed-equipment-expansion.json']:path.write_text(json.dumps(manifest,indent=2),encoding='utf8')
(run/'native-validation.json').write_text(json.dumps(cases,indent=2),encoding='utf8')
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
(run/'stub-disassembly.txt').write_text('\n'.join(f'{x.address:#x}: {x.mnemonic} {x.op_str}' for x in cs.disasm(stub,base+stub_rva)),encoding='utf8')
print(json.dumps(manifest,indent=2))
