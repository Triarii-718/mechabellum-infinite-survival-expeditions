"""Build a version-locked, additive native solo Survival reroll mod.

Only GameAssembly.dll changes. The existing config/pools and all earlier patches
are preserved byte for byte. All custom routines use the Windows x64 ABI.
"""
from pathlib import Path
from datetime import datetime, timezone
import sys, json, struct, hashlib
OUT=Path(__file__).parent
sys.path.insert(0,str(OUT/'python-libs'))
import pefile, capstone
from keystone import Ks, KS_ARCH_X86, KS_MODE_64
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b): return hashlib.sha256(b).hexdigest()
installed_source=(ROOT/'GameAssembly.dll').read_bytes()
source=installed_source
previous=None
if sha(source)!='339313eb33c291c40897ca6dade2e2a731ba0ffba0ccd5de54968981884d9b0e':
    previous=json.loads((OUT/'latest-solo-survival-rerolls.json').read_text(encoding='utf-8-sig'))
    supported={previous['files'][0]['modified_sha256']}
    if not previous['installed']:supported.add(previous['files'][0]['original_sha256'])
    assert sha(source) in supported,'Installed DLL has changed independently'
    source_path=Path(previous.get('pre_reroll_backup',previous['files'][0]['backup']))
    source=source_path.read_bytes()
assert sha(source)=='339313eb33c291c40897ca6dade2e2a731ba0ffba0ccd5de54968981884d9b0e'
pe=pefile.PE(data=source)
BASE=pe.OPTIONAL_HEADER.ImageBase
align=lambda n,a:(n+a-1)//a*a
CODE=align(pe.sections[-1].VirtualAddress+pe.sections[-1].Misc_VirtualSize,0x1000)
DATA=CODE+0x6000
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
ks=Ks(KS_ARCH_X86,KS_MODE_64)
functions={}; blobs={}; hooks=[]; originals={}
slots=['solo','current','dispatch','setup','update','clicked','cleanup',
       'register_wrap','prepare_wrap','state_wrap','remove_wrap','can_wrap','max_wrap']
addr={n:CODE+i*0x600 for i,n in enumerate(slots)}
def call(rva): return f'lea rax,[r15+{rva}]; call rax;'
def custom(n): return call(addr[n])
def mem(off): return f'[r15+{DATA+off}]'
def pro(rva):
    return f'''push r15; lea r15,[rip]; sub r15,{rva+9};
    push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14;
    sub rsp,0x88;'''
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
tail=ep.removesuffix('ret;')
def assemble(n,body):
    r=addr[n]
    code=bytes(ks.asm(pro(r)+body,addr=BASE+r)[0])
    assert len(code)<0x600,(n,len(code))
    blobs[r]=code;functions[n]={'rva':r,'bytes':len(code),'asm':pro(r)+body}
def ripref(rva):
    ins=next(cs.disasm(pe.get_data(rva,15),BASE+rva))
    o=next(o for o in ins.operands if o.type==capstone.CS_OP_MEM)
    return ins.address+ins.size+o.mem.disp-BASE
action_type=ripref(0x1aa8e80)
hide_method=ripref(0x1aa8e93)
pad_type=ripref(0x18b27c2)

# Return the manager iff this is a local solo Survival player. PC.match=0x130;
# Match.battleInfo=0x30; gameMode=3, matchMode=0.
assemble('solo',f'''
 test rcx,rcx; jz no; mov rax,[rcx+0x130]; test rax,rax; jz no;
 mov rdx,[rax+0x30]; test rdx,rdx; jz no;
 cmp dword ptr [rdx+0x58],3; jne no;
 cmp dword ptr [rdx+0x5c],0; jne no;
 mov rax,[rcx+0x168]; jmp done;
 no: xor eax,eax;
 done: {ep}
''')
# Return current group only when a real selection is pending.
assemble('current',f'''
 test rcx,rcx; jz no; mov edx,[rcx+0x68]; test edx,edx; js no;
 mov rax,[rcx+0x50]; test rax,rax; jz no;
 cmp edx,[rax+0x18]; jae no; mov rax,[rax+0x10]; test rax,rax; jz no;
 cmp edx,[rax+0x18]; jae no; mov rax,[rax+rdx*8+0x20];
 test rax,rax; jz no; cmp dword ptr [rax+0x18],0; jg done;
 no: xor eax,eax;
 done: {ep}
''')
assemble('dispatch',f'''
 mov rbx,rax; mov rsi,rcx; mov rdi,rdx; mov rbp,r8;
 mov rcx,rdi; {custom('solo')} test rax,rax; jz fallback;
 mov r12,rax; cmp dword ptr [r12+0x30],1000; jge done;
 mov rcx,r12; {custom('current')} test rax,rax; jz done;
 mov rax,[rsi+0x10]; test rax,rax; jz done; mov r13d,[rax+0x64];
 cmp byte ptr [r12+0x6c],0; je regular;
 cmp dword ptr [r12+0x68],0; jne regular;
 mov rcx,rsi; mov edx,r13d; xor r8d,r8d; {call(0x1d2aee0)} jmp replace;
 regular:
 mov rcx,rsi; xor edx,edx; {call(0x1d2c090)} test rax,rax; jz done;
 mov rdx,rax; mov rcx,rsi; mov r8d,r13d; xor r9d,r9d; {call(0x1d2ac10)}
 replace:
 test rax,rax; jz done; cmp dword ptr [rax+0x18],0; jle done;
 mov rdx,rax; mov rcx,r12; xor r8d,r8d; {call(0x1d27b80)}
 inc dword ptr {mem(40)};
 done: {ep}
 fallback:
 mov rax,rbx; mov rcx,rsi; mov rdx,rdi; mov r8,rbp;
 {tail} jmp qword ptr [rax+0x198];
''')

# Clone the existing hide control. Unity remaps its serialized children; the
# delegate and label are then replaced on the clone only.
assemble('setup',f'''
 mov rbx,rcx; mov rcx,[rbx+0x40]; {custom('solo')} test rax,rax; jz done;
 cmp qword ptr {mem(0)},rbx; je done;
 cmp qword ptr {mem(8)},0; jne done;
 lea rcx,[r15+{action_type}]; {call(0x3186e0)}
 lea rcx,[r15+{hide_method}]; {call(0x3186e0)}
 mov rax,[r15+{action_type}]; test rax,rax; jz done; test al,1; jnz done;
 mov rax,[r15+{hide_method}]; test rax,rax; jz done; test al,1; jnz done;
 mov rsi,[rbx+0x28]; test rsi,rsi; jz done;
 mov rdi,[rsi+0xe0]; test rdi,rdi; jz done;
 mov rcx,rdi; xor edx,edx; {call(0x2d7ee00)} test rax,rax; jz done;
 mov rcx,rax; xor edx,edx; {call(0x2da8e20)} test rax,rax; jz done;
 mov rdx,rax; mov rcx,rdi; xor r8d,r8d; xor r9d,r9d; {call(0x2d9a2f0)}
 test rax,rax; jz done; mov rdi,rax;
 mov qword ptr {mem(8)},rdi; mov qword ptr {mem(0)},rbx;
 mov rcx,rdi; xor edx,edx; {call(0x304e50)} mov dword ptr {mem(24)},eax;
 mov qword ptr [rdi+0xd8],0;
 mov rcx,rdi; xor edx,edx; {call(0x2d7ee00)} test rax,rax; jz done;
 mov rcx,rax; mov rdx,{struct.unpack('<Q',struct.pack('<ff',280,-38))[0]}; xor r8d,r8d; {call(0x2da1910)}
 mov rcx,[rsi+0x118]; test rcx,rcx; jz done; cmp qword ptr [rcx+0x18],0; je done;
 mov rcx,[rcx+0x20]; test rcx,rcx; jz done; mov rcx,[rcx];
 {call(0x291280)} mov rcx,rax; {call(0x3059c0)} mov r12,rax;
 mov rcx,rdi; xor edx,edx; {call(0x2d7ed50)} mov rdx,r12;
 mov rcx,rax; mov r8d,1; xor r9d,r9d; {call(0x2d81300)}
 mov qword ptr {mem(16)},rax; test rax,rax; jz done;
 mov rcx,rax; xor edx,edx; {call(0x304e50)} mov dword ptr {mem(28)},eax;
 mov rsi,qword ptr {mem(0x100)}; test rsi,rsi; jnz method_ready;
 mov rdx,[r15+{hide_method}]; lea rcx,{mem(0x100)};
 xor eax,eax;
 copy_method: mov r8,[rdx+rax]; mov [rcx+rax],r8; add eax,8; cmp eax,0x58; jb copy_method;
 lea rax,[r15+{addr['clicked']}]; mov qword ptr {mem(0x100)},rax; mov qword ptr {mem(0x108)},rax;
 method_ready:
 mov rcx,[r15+{action_type}]; {call(0x2ea530)} mov r12,rax;
 mov rcx,rax; mov rdx,rbx; lea r8,{mem(0x100)}; xor r9d,r9d; {call(0x4d25b0)}
 mov rcx,rdi; mov rdx,r12; xor r8d,r8d; {call(0x18de120)}
 mov dword ptr {mem(44)},1;
 done: {ep}
''')

assemble('update',f'''
 mov rbx,rcx; cmp qword ptr {mem(0)},rbx; jne done;
 mov rdi,qword ptr {mem(8)}; test rdi,rdi; jz done;
 mov rcx,rdi; xor edx,edx; {call(0x2d9b200)} test al,al; jz done;
 mov rcx,[rbx+0x40]; {custom('solo')} mov r12,rax; xor esi,esi;
 test rax,rax; jz visibility; cmp byte ptr [rbx+0x48],0; je visibility;
 mov rcx,r12; {custom('current')} test rax,rax; setne sil;
 visibility:
 mov rcx,rdi; xor edx,edx; {call(0x2d7ed50)}
 mov rcx,rax; mov edx,esi; xor r8d,r8d; {call(0x2d81da0)}
 test esi,esi; jz done;
 mov ebp,1000; sub ebp,[r12+0x30]; xor eax,eax; test ebp,ebp; cmovl ebp,eax;
 mov rcx,rdi; xor edx,edx; test ebp,ebp; setg dl; xor r8d,r8d; {call(0x18defd0)}
 lea rsi,[rsp+0x40]; mov rax,0x28206c6c6f726552; mov [rsi],rax;
 lea rdi,[rsp+0x60]; mov byte ptr [rdi],0; dec rdi; mov byte ptr [rdi],')';
 mov eax,ebp; mov ecx,10;
 digit: xor edx,edx; div ecx; add dl,'0'; dec rdi; mov [rdi],dl; test eax,eax; jnz digit;
 lea rdx,[rsi+8];
 copy_digit: mov al,[rdi]; mov [rdx],al; inc rdi; inc rdx; test al,al; jnz copy_digit;
 mov rcx,rsi; {call(0x305780)} mov r13,rax;
 mov rdi,qword ptr {mem(16)}; test rdi,rdi; jz done; xor ebp,ebp;
 text_loop: cmp rbp,[rdi+0x18]; jae done; mov rcx,[rdi+rbp*8+0x20]; test rcx,rcx; jz next_text;
 mov rdx,r13; xor r8d,r8d; {call(0x18c55f0)}
 next_text: inc ebp; jmp text_loop;
 done: {ep}
''')

# Dispatch the existing refresh player action, so validation, usage count,
# listeners and reinforcement history follow the game's ordinary path.
assemble('clicked',f'''
 mov rbx,rcx; cmp qword ptr {mem(0)},rbx; jne done;
 cmp dword ptr {mem(32)},0; jne done;
 mov rdi,[rbx+0x40]; mov rcx,rdi; {custom('solo')} test rax,rax; jz done;
 mov r12,rax; cmp dword ptr [r12+0x30],1000; jge done;
 cmp byte ptr [rbx+0x48],0; je done;
 mov rcx,r12; {custom('current')} test rax,rax; jz done;
 mov dword ptr {mem(32)},1;
 lea rcx,[r15+{pad_type}]; {call(0x3186e0)}
 mov rcx,[r15+{pad_type}]; {call(0x2ea530)} mov rsi,rax;
 mov rcx,rax; xor edx,edx; {call(0x1d0b9e0)}
 mov rcx,rdi; mov rdx,rsi; xor r8d,r8d; {call(0x1c06330)}
 test al,al; jz clear_busy;
 mov rcx,rbx; xor edx,edx; {call(0x1aa93d0)}
 clear_busy:
 mov dword ptr {mem(32)},0;
 done: {ep}
''')
assemble('cleanup',f'''
 cmp qword ptr {mem(0)},rcx; jne done;
 mov rbx,qword ptr {mem(8)}; test rbx,rbx; jz handles;
 mov rcx,rbx; xor edx,edx; {call(0x2d9b200)} test al,al; jz handles;
 mov rcx,rbx; xor edx,edx; {call(0x2d7ed50)}
 mov rcx,rax; xor edx,edx; {call(0x2d98f30)}
 handles:
 mov ecx,dword ptr {mem(24)}; test ecx,ecx; jz text_handle; {call(0x304e30)}
 text_handle: mov ecx,dword ptr {mem(28)}; test ecx,ecx; jz clear; {call(0x304e30)}
 clear: xor eax,eax; mov qword ptr {mem(0)},rax; mov qword ptr {mem(8)},rax;
 mov qword ptr {mem(16)},rax; mov qword ptr {mem(24)},rax; mov dword ptr {mem(32)},eax;
 done: {ep}
''')

# Trampolines contain only verified whole non-relative prologue instructions.
TRAMP=CODE+0x5000
def hook_original(rva,n):
    global TRAMP
    stolen=b''
    for ins in cs.disasm(pe.get_data(rva,32),BASE+rva):
        assert not any(o.type==capstone.CS_OP_MEM and o.mem.base==capstone.x86_const.X86_REG_RIP for o in ins.operands)
        assert ins.mnemonic not in ['jmp','call']
        stolen+=ins.bytes
        if len(stolen)>=5:break
    tr=TRAMP; TRAMP+=0x40
    blobs[tr]=stolen+bytes(ks.asm(f'jmp {BASE+rva+len(stolen)}',addr=BASE+tr+len(stolen))[0])
    hooks.append(dict(rva=rva,stolen=stolen.hex(),target=addr[n]))
    originals[n]=tr
    return tr
for name,rva,helper,before in [
    ('register_wrap',0x1aa8d20,'setup',False),
    ('prepare_wrap',0x1aa93d0,'setup',False),
    ('state_wrap',0x1aa8550,'update',False),
    ('remove_wrap',0x1aa8f20,'cleanup',True)]:
    tr=hook_original(rva,name)
    body=f'mov rbx,rcx; mov rsi,rdx;'
    if before:body+=f'{custom(helper)} mov rcx,rbx; mov rdx,rsi; {call(tr)}'
    else:body+=f'{call(tr)} mov rcx,rbx; {custom(helper)}'
    if name in ['register_wrap','prepare_wrap']:body+=f'mov rcx,rbx; {custom("update")}'
    assemble(name,body+ep)
for name,rva in [('can_wrap',0x1d27250),('max_wrap',0x1d27830)]:
    tr=hook_original(rva,name)
    result='mov eax,1000;' if name=='max_wrap' else 'cmp dword ptr [rbx+0x30],1000; setl al; movzx eax,al;'
    # PlayerModule.match at +0x20 is a Match, not a PlayerController. Check
    # its BattleInfo directly, as confirmed by ReinforcementManager..ctor.
    assemble(name,f'''mov rbx,rcx; mov rsi,rdx;
        mov rax,[rbx+0x20]; test rax,rax; jz fallback;
        mov rax,[rax+0x30]; test rax,rax; jz fallback;
        cmp dword ptr [rax+0x58],3; jne fallback;
        cmp dword ptr [rax+0x5c],0; jne fallback;
        {result} {ep}
        fallback: mov rcx,rbx; mov rdx,rsi; {tail} jmp {BASE+tr};''')
assert pe.get_data(0x1c0547b,6).hex()=='ff9098010000'
hooks.append(dict(rva=0x1c0547b,stolen='ff9098010000',target=addr['dispatch'],call=True))

# Emit actual unwind metadata for every non-leaf custom routine and relocate
# the original runtime-function table intact. No existing runtime entry changes.
code=bytearray(0x6000)
for r,b in blobs.items():code[r-CODE:r-CODE+len(b)]=b
data=bytearray(0x1000)
unwind_at=0x200
runtime=[]
for n,f in functions.items():
    instructions=list(cs.disasm(blobs[f['rva']],BASE+f['rva']))
    uc=[];pro_end=None
    regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
    for ins in instructions:
        end=ins.address+ins.size-(BASE+f['rva'])
        if ins.mnemonic=='push':uc.append((end,regs[ins.op_str]<<4))
        if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':
            uc.append((end,1,0x88//8));pro_end=end;break
    assert pro_end
    codes=b''
    for c in reversed(uc):
        codes+=bytes(c[:2])
        if len(c)==3:codes+=struct.pack('<H',c[2])
    count=len(codes)//2
    unwind=bytes([1,pro_end,count,0])+codes
    unwind+=b'\0'*(-len(unwind)%4)
    data[unwind_at:unwind_at+len(unwind)]=unwind
    runtime.append((f['rva'],f['rva']+f['bytes'],DATA+unwind_at))
    f['unwind_rva']=DATA+unwind_at
    unwind_at+=len(unwind)
old_dir=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_pdata=pe.get_data(old_dir.VirtualAddress,old_dir.Size)
assert len(old_pdata)%12==0
runtime=list(struct.iter_unpack('<III',old_pdata))+runtime
runtime.sort()
new_pdata=b''.join(struct.pack('<III',*r) for r in runtime)
pdata_rva=DATA+len(data)
data.extend(new_pdata)
data_vsize=len(data)
data.extend(b'\0'*(-len(data)%0x200))
modified=bytearray(source)
assert len(modified)==pe.sections[-1].PointerToRawData+pe.sections[-1].SizeOfRawData
rawcode=len(modified);rawdata=rawcode+len(code)
modified.extend(code);modified.extend(data)
for i,(name,rva,vsize,rawsize,raw,flags) in enumerate([
    (b'.mbrer',CODE,len(code),len(code),rawcode,0x60000020),
    (b'.mbrdata',DATA,data_vsize,len(data),rawdata,0xc0000040)]):
    off=pe.sections[-1].get_file_offset()+40*(i+1)
    assert off+40<=pe.sections[0].PointerToRawData
    assert source[off:off+40]==b'\0'*40
    struct.pack_into('<8sIIIIIIHHI',modified,off,name.ljust(8,b'\0'),vsize,rva,rawsize,raw,0,0,0,0,flags)
struct.pack_into('<H',modified,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+2)
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(DATA+data_vsize,0x1000))
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+len(code))
struct.pack_into('<II',modified,old_dir.get_file_offset(),pdata_rva,len(new_pdata))
for h in hooks:
    off=pe.get_offset_from_rva(h['rva']);size=len(bytes.fromhex(h['stolen']))
    replacement=bytes(ks.asm(f'{"call" if h.get("call") else "jmp"} {BASE+h["target"]}',addr=BASE+h['rva'])[0])
    assert len(replacement)==5
    modified[off:off+size]=replacement+b'\x90'*(size-5)
check=pefile.PE(data=bytes(modified))
assert check.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size==len(new_pdata)
assert all(check.get_data(r,len(b))==b for r,b in blobs.items())
# Explicitly preserve old patches and the entire original DLL except hooks and
# newly declared PE headers/directories. Pool/config assets are never written.
allowed=set()
for h in hooks:
    off=pe.get_offset_from_rva(h['rva']);allowed.update(range(off,off+len(bytes.fromhex(h['stolen']))))
for start,size in [(pe.sections[-1].get_file_offset()+40,80),
 (pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),2),
 (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),4),
 (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),4),
 (old_dir.get_file_offset(),8)]:allowed.update(range(start,start+size))
assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(source,modified)))
assert (ROOT/'GameAssembly.dll').read_bytes()==installed_source
run=OUT/'solo-survival-rerolls'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for kind,b in [('backup',installed_source),('staged',modified)]:
    dest=run/kind/'GameAssembly.dll';dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
manifest=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
    files=[dict(relative_path='GameAssembly.dll',source=str(ROOT/'GameAssembly.dll'),backup=str(run/'backup/GameAssembly.dll'),staged=str(run/'staged/GameAssembly.dll'),original_sha256=sha(installed_source),modified_sha256=sha(modified))],
    pre_reroll_backup=str(source_path) if previous else str(run/'backup/GameAssembly.dll'),
    revision=3,fix='Preserve metadata initialization fix; correct allowance guards to use PlayerModule.match as a Match so the native refresh action passes validation.',
    preserved_assets={'Mechabellum_Data/level0':sha((ROOT/'Mechabellum_Data/level0').read_bytes())},
    scope='Solo Survival only',rerolls_per_round=1000,code_rva=CODE,data_rva=DATA,
    hooks=hooks,functions=functions,original_trampolines=originals,
    action_type_rva=action_type,hide_method_rva=hide_method,pad_type_rva=pad_type,
    behavior='Clone a Reroll button. Dispatch native refresh action, regenerate the current regular/unit group through Survival generators, replace only that group. Existing history, pool exclusions, Equipment Expansion guarantee and deployment counter reset are retained.')
for p in [run/'manifest.json',OUT/'latest-solo-survival-rerolls.json']:p.write_text(json.dumps(manifest,indent=2),encoding='utf8')
(run/'disassembly.txt').write_text('\n\n'.join(n+'\n'+'\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(blobs[f['rva']],BASE+f['rva'])) for n,f in functions.items()),encoding='utf8')
print(json.dumps({k:v for k,v in manifest.items() if k!='functions'},indent=2))
