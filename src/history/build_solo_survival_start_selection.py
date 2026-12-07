"""Add Practice's opening officer/army choice to solo Survival only.

Keep Survival's generator, regular pool, rerolls and config. Build an isolated
normal-generator instance to obtain only its opening officer candidate list.
The stock entry UI, pairing, action and army application paths remain in use.
"""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,struct,hashlib
OUT=Path(__file__).parent
sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b):return hashlib.sha256(b).hexdigest()
installed_source=(ROOT/'GameAssembly.dll').read_bytes()
source=installed_source
previous=None
if sha(source)!='e3ed8f7edda892391cb261026c1a406887c79f15246d21ec13335caae1e869ef':
    previous=json.loads((OUT/'latest-solo-survival-start-selection.json').read_text(encoding='utf-8-sig'))
    assert previous.get('installed') and sha(source)==previous['files'][0]['modified_sha256']
    source=Path(previous.get('pre_selection_backup',previous['files'][0]['backup'])).read_bytes()
assert sha(source)=='e3ed8f7edda892391cb261026c1a406887c79f15246d21ec13335caae1e869ef'
preserved={str(p):sha(p.read_bytes()) for p in [ROOT/'Mechabellum_Data/level0',OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv']}
assert preserved[str(ROOT/'Mechabellum_Data/level0')]=='2f461e949c6a0eb24e0aa399c07d1f8682afe2c8860b89d92a2af5d29fc7096d'
pe=pefile.PE(data=source)
BASE=pe.OPTIONAL_HEADER.ImageBase
align=lambda n,a:(n+a-1)//a*a
CODE=align(pe.sections[-1].VirtualAddress+pe.sections[-1].Misc_VirtualSize,0x1000)
ks=Ks(KS_ARCH_X86,KS_MODE_64)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
functions={};blobs={};hooks=[]
addr={n:CODE+i*0x500 for i,n in enumerate(['solo_match','enabled','init','initial_army','enabled_original','init_original','player_enabled'])}
def call(rva):return f'lea rax,[r15+{rva}]; call rax;'
def pro(rva):
    return f'''push r15; lea r15,[rip]; sub r15,{rva+9};
    push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14;
    sub rsp,0x88;'''
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
tail=ep.removesuffix('ret;')
def assemble(n,body):
    r=addr[n];assembly=pro(r)+body
    code=bytes(ks.asm(assembly,addr=BASE+r)[0]);assert len(code)<0x500
    blobs[r]=code;functions[n]=dict(rva=r,bytes=len(code),asm=assembly)
assemble('solo_match',f'''
    test rcx,rcx; jz no;
    mov rax,[rcx+0x30]; test rax,rax; jz no;
    cmp dword ptr [rax+0x58],3; jne no;
    cmp dword ptr [rax+0x5c],0; jne no;
    mov eax,1; jmp done;
    no: xor eax,eax;
    done: {ep}
''')
assemble('enabled',f'''
    mov rbx,rcx; mov rsi,rdx;
    test rcx,rcx; jz fallback;
    mov rcx,[rcx+0x20]; {call(addr['solo_match'])}
    test al,al; jz fallback;
    mov eax,1; {ep}
    fallback: mov rcx,rbx; mov rdx,rsi; {tail} jmp {BASE+addr['enabled_original']};
''')
assemble('init',f'''
    mov rbx,rcx; mov rbp,rdx;
    {call(addr['init_original'])}
    mov rcx,[rbx+0x10]; {call(addr['solo_match'])}
    test al,al; jz done;
    mov rcx,[rbx]; {call(0x2ea530)}
    mov rsi,rax;
    mov rcx,rax; mov rdx,[rbx+0x10]; xor r8d,r8d; {call(0x1d31b50)}
    mov rcx,rsi; xor edx,edx; {call(0x1d303c0)}
    mov rdx,[rsi+0x38]; mov [rbx+0x38],rdx;
    lea rcx,[rbx+0x38]; {call(0x317970)}
    done: {ep}
''')
assemble('initial_army',f'''
    mov rbx,rcx; mov rsi,rdx;
    mov rcx,[rcx+0x10]; {call(addr['solo_match'])}
    test al,al; jz fallback;
    {ep}
    fallback: mov rcx,rbx; mov rdx,rsi; {tail} jmp {BASE+0x1ca03e0};
''')
assemble('player_enabled',f'''
    mov rbx,rcx; mov rbp,rdx; mov rsi,r8;
    mov rcx,[rcx+0x10]; {call(addr['solo_match'])}
    test al,al; jz fallback;
    test rbp,rbp; jz no;
    mov rax,[rbx+0x40]; test rax,rax; jz no;
    cmp [rbp+0x140],rax; sete al; movzx eax,al; {ep}
    no: xor eax,eax; {ep}
    fallback: mov rcx,rbx; mov rdx,rbp; mov r8,rsi;
    mov rax,[rcx]; {tail} jmp qword ptr [rax+0x228];
''')
# Whole-instruction entry trampolines, without RIP-relative stolen operands.
for n,rva,size in [('enabled_original',0x1bf73a0,6),('init_original',0x1d30f30,5)]:
    stolen=pe.get_data(rva,size)
    instructions=list(cs.disasm(stolen,BASE+rva))
    assert sum(i.size for i in instructions)==size
    assert all('rip' not in i.op_str and i.mnemonic not in ['call','jmp'] for i in instructions)
    blobs[addr[n]]=stolen+bytes(ks.asm(f'jmp {BASE+rva+size}',addr=BASE+addr[n]+size)[0])
    hooks.append(dict(rva=rva,stolen=stolen.hex(),target=addr[n.removesuffix('_original')],call=False))
assert pe.get_data(0x1bf73a0,6).hex()=='40534883ec20'
assert pe.get_data(0x1d30f30,5).hex()=='48894c2408'
assert pe.get_data(0x1ca16f4,5).hex()=='e8e7ecffff'
hooks.append(dict(rva=0x1ca16f4,stolen=pe.get_data(0x1ca16f4,5).hex(),target=addr['initial_army'],call=True))
# The per-player virtual gate must exclude the opponent as well as enable the
# match-level selection phase. Core OnEnterEntry then calls FinishDeploy for
# the opponent, and OnMatchPrepareOver skips its nonexistent selected army.
for rva in [0x1bfb53c,0x1bfaf1c,0x1bfb264,0x1cda9bf,0x1cdb80f,0x1bf77f3]:
    ins=next(cs.disasm(pe.get_data(rva,15),BASE+rva))
    assert ins.mnemonic=='call' and ins.op_str in ['qword ptr [r9 + 0x228]','qword ptr [rax + 0x228]'],(hex(rva),ins.op_str)
    hooks.append(dict(rva=rva,stolen=ins.bytes.hex(),target=addr['player_enabled'],call=True))
payload=bytearray(0x3000)
for r,b in blobs.items():payload[r-CODE:r-CODE+len(b)]=b
unwind_at=0x2800;new_runtime=[]
registers={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
for n,f in functions.items():
    uc=[];pro_end=None
    for ins in cs.disasm(blobs[f['rva']],BASE+f['rva']):
        end=ins.address+ins.size-BASE-f['rva']
        if ins.mnemonic=='push':uc.append((end,registers[ins.op_str]<<4))
        if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':
            uc.append((end,1,0x88//8));pro_end=end;break
    assert pro_end
    codes=b''
    for c in reversed(uc):
        codes+=bytes(c[:2])
        if len(c)==3:codes+=struct.pack('<H',c[2])
    unwind=bytes([1,pro_end,len(codes)//2,0])+codes
    unwind+=b'\0'*(-len(unwind)%4)
    payload[unwind_at:unwind_at+len(unwind)]=unwind
    new_runtime.append((f['rva'],f['rva']+f['bytes'],CODE+unwind_at))
    f['unwind_rva']=CODE+unwind_at
    unwind_at+=len(unwind)
assert unwind_at<=0x3000
# Entry trampolines describe only their relocated prefix, not the rest of the
# original prolog (which has not executed yet while RIP is in a trampoline).
directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_runtime=list(struct.iter_unpack('<III',pe.get_data(directory.VirtualAddress,directory.Size)))
for n,entry,size in [('enabled_original',0x1bf73a0,6),('init_original',0x1d30f30,5)]:
    assert any(x[0]==entry for x in old_runtime)
    if n=='enabled_original':
        # push rbx ends at +2; sub rsp,0x20 ends at +6.
        unwind=bytes([1,6,2,0,6,0x32,2,0x30])
    else:
        # mov [rsp+8],rcx does not change the stack/nonvolatile registers.
        unwind=bytes([1,5,0,0])
    payload[unwind_at:unwind_at+len(unwind)]=unwind
    new_runtime.append((addr[n],addr[n]+len(blobs[addr[n]]),CODE+unwind_at))
    unwind_at+=len(unwind)
assert unwind_at<=0x3000
runtime=sorted(old_runtime+new_runtime)
pdata=b''.join(struct.pack('<III',*x) for x in runtime)
pdata_rva=CODE+len(payload);payload.extend(pdata)
vsize=len(payload);payload.extend(b'\0'*(-len(payload)%pe.OPTIONAL_HEADER.FileAlignment))
modified=bytearray(source)
assert len(modified)==pe.sections[-1].PointerToRawData+pe.sections[-1].SizeOfRawData
raw=len(modified);modified.extend(payload)
header=pe.sections[-1].get_file_offset()+40
assert header+40<=pe.sections[0].PointerToRawData and source[header:header+40]==b'\0'*40
struct.pack_into('<8sIIIIIIHHI',modified,header,b'.mbstart',vsize,CODE,len(payload),raw,0,0,0,0,0x60000020)
struct.pack_into('<H',modified,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+1)
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(CODE+vsize,pe.OPTIONAL_HEADER.SectionAlignment))
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+len(payload))
struct.pack_into('<II',modified,directory.get_file_offset(),pdata_rva,len(pdata))
for h in hooks:
    code=bytes(ks.asm(f'{"call" if h["call"] else "jmp"} {BASE+h["target"]}',addr=BASE+h['rva'])[0]);assert len(code)==5
    size=len(bytes.fromhex(h['stolen']));off=pe.get_offset_from_rva(h['rva'])
    modified[off:off+size]=code+b'\x90'*(size-5)
check=pefile.PE(data=bytes(modified))
assert all(check.get_data(r,len(b))==b for r,b in blobs.items())
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==runtime
allowed=set()
for h in hooks:
    off=pe.get_offset_from_rva(h['rva']);allowed.update(range(off,off+len(bytes.fromhex(h['stolen']))))
for start,size in [(header,40),(pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),2),
    (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),4),
    (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),4),(directory.get_file_offset(),8)]:
    allowed.update(range(start,start+size))
assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(source,modified)))
assert all(sha(Path(p).read_bytes())==h for p,h in preserved.items())
assert (ROOT/'GameAssembly.dll').read_bytes()==installed_source
run=OUT/'solo-survival-start-selection'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for kind,b in [('backup',installed_source),('staged',modified)]:
    path=run/kind/'GameAssembly.dll';path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b)
m=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
    scope='Solo Survival (BattleInfo gameMode=3, matchMode=0) only',
    files=[dict(relative_path='GameAssembly.dll',source=str(ROOT/'GameAssembly.dll'),
        backup=str(run/'backup/GameAssembly.dll'),staged=str(run/'staged/GameAssembly.dll'),
        original_sha256=sha(installed_source),modified_sha256=sha(modified))],
    revision=2,fix='Restrict solo Survival starting-card participation to the human main team. Existing entry loop automatically finishes the AI opponent, and army preparation skips it.',
    pre_selection_backup=str(Path(previous.get('pre_selection_backup',previous['files'][0]['backup']))) if previous else str(run/'backup/GameAssembly.dll'),
    code_rva=CODE,functions=functions,trampolines={n:addr[n] for n in ['enabled_original','init_original']},hooks=hooks,
    preserved_files=preserved,validation=dict(pre_selection_dll_bytes_preserved_except_nine_hooks_and_pe_headers=True,
        original_runtime_entries_preserved=len(old_runtime),new_runtime_entries=len(new_runtime)),
    behavior='Enable stock entry selection. Initialize an isolated generator with the existing normal Init and copy only its opening list. Use stock officer/army pairing and selection actions. Skip Survival automatic army grant in solo; normal PrepareAdvanceTeam supplies the chosen army. Survival regular pools and config untouched.')
for p in [run/'manifest.json',OUT/'latest-solo-survival-start-selection.json']:
    p.write_text(json.dumps(m,indent=2),encoding='utf8')
(run/'disassembly.txt').write_text('\n\n'.join(n+'\n'+'\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(blobs[r],BASE+r)) for n,r in addr.items()),encoding='utf8')
print(json.dumps({k:v for k,v in m.items() if k!='functions'},indent=2))
