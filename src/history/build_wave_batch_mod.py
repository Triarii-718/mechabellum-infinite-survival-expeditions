"""Batch only Survival's client promotion work; preserve its native generator."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, json, shutil, struct, sys
P = Path(__file__).resolve().parent
sys.path.insert(0, str(P / 'python-libs'))
import capstone, pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def align(n, a): return (n + a - 1) // a * a
prev = json.loads((P / 'latest-experimental-knell-size-fix.json').read_text())
assert prev['installed']
expected = {f['source']: f['modified_sha256'] for f in prev['files']}
expected.update(prev['preserved_files'])
assert all(sha(p) == h for p, h in expected.items()), 'Installed baseline changed'
G = Path(prev['game_path'])
R = P / 'wave-promotion-batch' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup = R / 'backup/GameAssembly.dll'
backup.parent.mkdir(parents=True)
shutil.copyfile(G / 'GameAssembly.dll', backup)
source = backup.read_bytes()
pe = pefile.PE(data=source)
last = pe.sections[-1]
assert last.Name.rstrip(b'\0') == b'.mbsturm'
assert last.PointerToRawData + last.SizeOfRawData == len(source)
CODE = align(last.VirtualAddress + last.Misc_VirtualSize, 0x1000)
data = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.mbrdata')
DATA = data.VirtualAddress + align(data.Misc_VirtualSize, 8)
assert DATA + 8 <= data.VirtualAddress + data.SizeOfRawData
assert pe.get_data(DATA, 8) == bytes(8), 'RW padding is not unused'
iat = next(i.address - pe.OPTIONAL_HEADER.ImageBase for d in pe.DIRECTORY_ENTRY_IMPORT
    for i in d.imports if i.name == b'GetCurrentThreadId')
ks = Ks(KS_ARCH_X86, KS_MODE_64)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
slots = dict(scope_entry=0x0000, scope_body=0x0100, cleanup=0x0800,
    probe=0x0900, active=0x0a00, find=0x0c00, battle_hook=0x0e00,
    battle_original=0x1100, base_hook=0x1200, close_hook=0x1600,
    show_hook=0x1700, client_tail=0x1800)
addr = {k: CODE + n for k, n in slots.items()}
CAPACITY = 2000  # The unchanged GRWhile upgrade loop permits at most 2000 iterations.
FRAME = align(0x40 + 0x40 + CAPACITY * 64, 16)
asm = {}
# All state is scoped to this one existing Survival call site. A nested entry
# takes the original path, and a native unwind handler restores the old scope.
asm['scope_entry'] = f'''
 cmp qword ptr [rip+0x12345678],0
 jne {0x1ccf310}
 jmp {addr['scope_body']}
'''
asm['probe'] = '''
 mov r10,rsp
 mov r11,rax
 again:
 cmp r11,0x1000
 jbe last
 sub r10,0x1000
 test byte ptr [r10],al
 sub r11,0x1000
 jmp again
 last:
 sub r10,r11
 test byte ptr [r10],al
 ret
'''
asm['scope_body'] = f'''
 push rbx
 push rsi
 push rdi
 mov eax,{FRAME}
 call {addr['probe']}
 sub rsp,rax
 mov rdi,rcx
 lea rbx,[rsp+0x40]
 mov qword ptr [rbx],0
 mov rax,[rdi+0x18]
 mov [rbx+8],rax
 mov rax,qword ptr [rip+0x12345678]
 mov [rbx+0x10],rax
 mov dword ptr [rbx+0x18],1
 call qword ptr [rip+0x12345679]
 mov [rbx+0x1c],eax
 mov qword ptr [rip+0x12345678],rbx
 mov rcx,rdi
 xor edx,edx
 call {0x1ccf310}
 mov [rsp+0x30],rax
 mov dword ptr [rbx+0x18],2
 xor esi,esi
 flush:
 cmp rsi,[rbx]
 jae finished
 mov rax,rsi
 shl rax,6
 lea rdi,[rbx+rax+0x40]
 mov rcx,[rdi+0x10]
 test rcx,rcx
 jz visual
 mov rdx,[rdi+8]
 mov r8,[rdi]
 mov r9,[rdi+0x18]
 mov rax,[rdi+0x20]
 mov [rsp+0x20],rax
 call {addr['battle_original']}
 visual:
 mov rcx,[rdi+0x28]
 test rcx,rcx
 jz next
 mov rdx,[rdi+8]
 mov r8,[rdi]
 mov r9,[rdi+0x30]
 mov qword ptr [rsp+0x20],0
 mov qword ptr [rsp+0x28],0
 call {addr['client_tail']}
 next:
 inc esi
 jmp flush
 finished:
 mov rax,[rbx+0x10]
 mov qword ptr [rip+0x12345678],rax
 mov rax,[rsp+0x30]
 add rsp,{FRAME}
 pop rdi
 pop rsi
 pop rbx
 ret
'''
asm['cleanup'] = '''
 lea rax,[rdx+0x40]
 cmp qword ptr [rip+0x12345678],rax
 jne done
 mov r10,[rax+0x10]
 mov qword ptr [rip+0x12345678],r10
 done:
 mov eax,1
 ret
'''
# Preserve all four argument registers around the imported thread-ID query.
asm['active'] = '''
 sub rsp,0x58
 mov [rsp+0x20],rcx
 mov [rsp+0x28],rdx
 mov [rsp+0x30],r8
 mov [rsp+0x38],r9
 mov rax,qword ptr [rip+0x12345678]
 mov [rsp+0x40],rax
 test rax,rax
 jz inactive
 call qword ptr [rip+0x12345679]
 mov r10,[rsp+0x40]
 cmp eax,[r10+0x1c]
 jne inactive
 mov rax,r10
 jmp restore
 inactive:
 xor eax,eax
 restore:
 mov rcx,[rsp+0x20]
 mov rdx,[rsp+0x28]
 mov r8,[rsp+0x30]
 mov r9,[rsp+0x38]
 add rsp,0x58
 ret
'''
# Return the unique record for a squad, retaining first-touch order.
asm['find'] = f'''
 mov r8,[rcx]
 xor r9d,r9d
 lea rax,[rcx+0x40]
 scan:
 cmp r9,r8
 jae append
 cmp [rax],rdx
 je done
 add rax,0x40
 inc r9
 jmp scan
 append:
 cmp r8,{CAPACITY}
 jae full
 inc qword ptr [rcx]
 mov [rax],rdx
 mov qword ptr [rax+8],0
 mov qword ptr [rax+0x10],0
 mov qword ptr [rax+0x18],0
 mov qword ptr [rax+0x20],0
 mov qword ptr [rax+0x28],0
 mov qword ptr [rax+0x30],0
 mov qword ptr [rax+0x38],0
 done:
 ret
 full:
 xor eax,eax
 ret
'''
asm['battle_hook'] = f'''
 sub rsp,0x68
 mov [rsp+0x20],rcx
 mov [rsp+0x28],rdx
 mov [rsp+0x30],r8
 mov [rsp+0x38],r9
 call {addr['active']}
 test rax,rax
 jz original
 cmp dword ptr [rax+0x18],1
 jne original
 cmp [rax+8],rdx
 jne original
 mov rcx,rax
 mov rdx,r8
 call {addr['find']}
 test rax,rax
 jz original
 mov r10,[rsp+0x20]
 mov [rax+0x10],r10
 mov r10,[rsp+0x28]
 mov [rax+8],r10
 mov r10,[rsp+0x38]
 mov [rax+0x18],r10
 mov r10,[rsp+0x90]
 mov [rax+0x20],r10
 add rsp,0x68
 ret
 original:
 mov rcx,[rsp+0x20]
 mov rdx,[rsp+0x28]
 mov r8,[rsp+0x30]
 mov r9,[rsp+0x38]
 add rsp,0x68
 jmp {addr['battle_original']}
'''
# Keep the original base performer, including its durability/XP snapshots,
# UnitSystem level writes, MechTeam.ChangeLevel and non-rendering callbacks.
asm['base_hook'] = f'''
 sub rsp,0x78
 mov [rsp+0x40],rcx
 mov [rsp+0x48],rdx
 mov [rsp+0x50],r8
 mov [rsp+0x58],r9
 call {addr['active']}
 test rax,rax
 jz original
 cmp dword ptr [rax+0x18],1
 jne original
 cmp [rax+8],rdx
 jne original
 mov rcx,rax
 mov rdx,r8
 call {addr['find']}
 test rax,rax
 jz original
 mov [rsp+0x60],rax
 mov r10,[rsp+0xa0]
 mov [rsp+0x20],r10
 mov r10,[rsp+0xa8]
 mov [rsp+0x28],r10
 mov rcx,[rsp+0x40]
 mov rdx,[rsp+0x48]
 mov r8,[rsp+0x50]
 mov r9,[rsp+0x58]
 call {0x1cdc1c0}
 mov rax,[rsp+0x60]
 mov r10,[rsp+0x40]
 mov [rax+0x28],r10
 mov r10,[rsp+0x48]
 mov [rax+8],r10
 mov r10,[rsp+0x58]
 mov [rax+0x30],r10
 lea rax,[rip+0x1234567a]
 mov [rsp+0x78],rax
 add rsp,0x78
 ret
 original:
 mov rcx,[rsp+0x40]
 mov rdx,[rsp+0x48]
 mov r8,[rsp+0x50]
 mov r9,[rsp+0x58]
 add rsp,0x78
 jmp {0x1cdc1c0}
'''
for name, original in [('close_hook', 0x1704050), ('show_hook', 0x1705360)]:
    asm[name] = f'''
 sub rsp,0x28
 call {addr['active']}
 test rax,rax
 jz original
 cmp [rax+8],r14
 jne original
 add rsp,0x28
 ret
 original:
 add rsp,0x28
 jmp {original}
'''
blobs = {}
for name, text in asm.items():
    code = bytearray(ks.asm(text, addr=addr[name])[0])
    for ins in cs.disasm(code, addr[name]):
        if ins.disp not in [0x12345678, 0x12345679, 0x1234567a]: continue
        target = {0x12345678: DATA, 0x12345679: iat, 0x1234567a: 0x16dfbab}[ins.disp]
        struct.pack_into('<i', code, ins.address-addr[name]+ins.disp_offset, target-ins.address-ins.size)
    blobs[name] = bytes(code)
stolen = pe.get_data(0x1bd0b50, 6)
assert stolen == bytes.fromhex('405356574154')
blobs['battle_original'] = stolen + bytes(ks.asm(f'jmp {0x1bd0b56}', addr=addr['battle_original']+6)[0])
client_prefix = pe.get_data(0x16df620, 35)
assert client_prefix.hex() == '48895c24084c894424184889542410565741564883ec70498bd9498bf84c8bf2488bf1'
enum_init = bytes(ks.asm('xorps xmm0,xmm0; xor eax,eax; movups [rsp+0x50],xmm0; mov [rsp+0x60],rax')[0])
tail = client_prefix + enum_init
blobs['client_tail'] = tail + bytes(ks.asm(f'jmp {0x16df74a}', addr=addr['client_tail']+len(tail))[0])
payload = bytearray(0x3000)
for name, code in blobs.items():
    following = min([n for n in slots.values() if n > slots[name]] + [0x2000])
    assert slots[name] + len(code) <= following, name
    payload[slots[name]:slots[name]+len(code)] = code

registers = {'rbx':3, 'rsi':6, 'rdi':7, 'r12':12, 'r14':14}
runtime = []
unwind_at = 0x2000
functions = {}
for name, code in blobs.items():
    functions[name] = dict(rva=addr[name], bytes=len(code), asm=asm.get(name, 'Verified original prefix plus relative jump'))
    if name in ['scope_entry', 'cleanup', 'probe', 'find']: continue
    codes = []
    pro_end = 0
    for ins in cs.disasm(code, addr[name]):
        end = ins.address + ins.size - addr[name]
        if name == 'client_tail' and end > 23: break
        if name == 'battle_original' and end > 6: break
        if ins.mnemonic == 'push':
            codes.append(bytes([end, registers[ins.op_str] << 4])); pro_end=end
        if name == 'client_tail' and ins.address == addr[name]:
            codes.append(bytes([end, (3 << 4) | 4]) + struct.pack('<H', 0x90 // 8)); pro_end=end
        if ins.mnemonic == 'sub' and ins.op_str.startswith('rsp, '):
            count = FRAME if ins.op_str == 'rsp, rax' else int(ins.op_str.split(', ')[1], 0)
            if count <= 128:
                codes.append(bytes([end, ((count-8)//8)<<4 | 2]))
            else:
                codes.append(bytes([end, 1])+struct.pack('<H', count//8))
            pro_end=end
            break
    assert codes, name
    packed = b''.join(reversed(codes))
    flags = 2 if name == 'scope_body' else 0
    unwind = bytes([1 | (flags << 3), pro_end, len(packed)//2, 0]) + packed
    unwind += bytes(-len(unwind) % 4)
    if flags: unwind += struct.pack('<I', addr['cleanup'])
    payload[unwind_at:unwind_at+len(unwind)] = unwind
    runtime.append((addr[name], addr[name]+len(code), CODE+unwind_at))
    functions[name].update(unwind_rva=CODE+unwind_at, unwind_bytes=unwind.hex())
    unwind_at += len(unwind)
assert unwind_at < len(payload)
directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_runtime = list(struct.iter_unpack('<III', pe.get_data(directory.VirtualAddress, directory.Size)))
all_runtime = sorted(old_runtime + runtime)
pdata_rva = CODE + len(payload)
pdata = b''.join(struct.pack('<III', *entry) for entry in all_runtime)
payload.extend(pdata)
new = bytearray(source)
raw_at = last.PointerToRawData + CODE - last.VirtualAddress
assert raw_at >= len(new)
new.extend(bytes(raw_at-len(new)))
new.extend(payload)
new.extend(bytes(-len(new) % pe.OPTIONAL_HEADER.FileAlignment))
edits = []
def edit(off, replacement, label, rva=None):
    old = bytes(new[off:off+len(replacement)])
    assert source[off:off+len(replacement)] == old
    new[off:off+len(replacement)] = replacement
    edits.append(dict(offset=off, rva=rva, before=old.hex(), after=replacement.hex(), label=label))
hooks = [(0x1caa1d2, 'scope_entry', True, 5), (0x1bd0b50, 'battle_hook', False, 6),
    (0x16df71f, 'close_hook', True, 5), (0x16df745, 'base_hook', True, 5),
    (0x16df8a3, 'show_hook', True, 5)]
for rva, target, call, length in hooks:
    if call:
        original_target = {'scope_entry':0x1ccf310,'close_hook':0x1704050,'base_hook':0x1cdc1c0,'show_hook':0x1705360}[target]
        assert pe.get_data(rva,5) == bytes(ks.asm(f'call {original_target}', addr=rva)[0])
    code = bytes(ks.asm(f'{"call" if call else "jmp"} {addr[target]}', addr=rva)[0])
    edit(pe.get_offset_from_rva(rva), code + b'\x90'*(length-len(code)), target, rva)
new_vsize = CODE - last.VirtualAddress + len(payload)
new_rawsize = len(new) - last.PointerToRawData
for off, value, label in [
    (last.get_field_absolute_offset('Misc_VirtualSize'), new_vsize, 'Extend existing RX section virtual size'),
    (last.get_field_absolute_offset('SizeOfRawData'), new_rawsize, 'Extend existing RX section raw size'),
    (data.get_field_absolute_offset('Misc_VirtualSize'), DATA+8-data.VirtualAddress, 'Expose eight bytes of zero RW section padding'),
    (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'), align(last.VirtualAddress+new_vsize, pe.OPTIONAL_HEADER.SectionAlignment), 'Image extent'),
    (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'), pe.OPTIONAL_HEADER.SizeOfCode+new_rawsize-last.SizeOfRawData, 'Code size')]:
    edit(off, struct.pack('<I', value), label)
edit(directory.get_file_offset(), struct.pack('<II', pdata_rva, len(pdata)), 'Relocate unchanged runtime table plus new unwind records')
allowed = set()
for e in edits: allowed.update(range(e['offset'], e['offset']+len(bytes.fromhex(e['before']))))
assert all(x==y or n in allowed for n,(x,y) in enumerate(zip(source,new)))
check = pefile.PE(data=bytes(new), fast_load=True)
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata)))) == all_runtime
assert check.get_data(DATA,8) == bytes(8)
for name, code in blobs.items(): assert check.get_data(addr[name],len(code)) == code
preserved_code = [(0x1ccf310,720),(0x1ccf670,160),(0x1ccf710,112),(0x1ccf780,896),
    (0x1ccfb00,688),(0x1cdc1c0,256),(0x1c0b490,320),(0x1e0bef0,624)]
for rva,size in preserved_code: assert check.get_data(rva,size)==pe.get_data(rva,size)
stage = R/'staged/GameAssembly.dll'
stage.parent.mkdir(parents=True)
stage.write_bytes(new)
assert all(sha(p)==h for p,h in expected.items())
m = dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,
    previous_manifest=str(Path(prev['run'])/'manifest.json'),
    files=[dict(relative_path='GameAssembly.dll',source=str(G/'GameAssembly.dll'),backup=str(backup),
        staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))],
    preserved_files={p:h for p,h in expected.items() if p!=str(G/'GameAssembly.dll')},
    functions=functions,edits=edits,code_rva=CODE,state_rva=DATA,thread_id_iat_rva=iat,
    scope_stack_bytes=FRAME,queue_capacity=CAPACITY,pdata_rva=pdata_rva,
    runtime=dict(original_entries=len(old_runtime),new_entries=len(runtime),all_original_entries_preserved=True),
    preserved_gameplay_code=[dict(rva=r,size=s) for r,s in preserved_code],
    validation=dict(exact_baseline_verified=True,backup_verified=True,only_documented_existing_bytes_changed=True,
        original_upgrade_loop_random_draws_budget_math_and_base_actions_byte_identical=True,
        all_data_assets_unchanged=True,all_previous_mods_preserved=True,ASLR_relative_code=True,
        stack_probes_and_native_unwind_cleanup_present=True),
    scope='The existing Survival LoadLevel -> UpgradeLevel.Execute call is scoped. Keep every original '
        'upgrade action and gameplay update; defer BattleSystem rebuild and client-only post-promotion '
        'refresh to one per changed squad after Execute returns. Suppress generation promotion animations. '
        'Other players, other threads, ordinary promotions and other Execute callers use original behavior.')
for path in [P/'latest-wave-promotion-batch.json',R/'manifest.json']:
    path.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),code_rva=hex(CODE),queue_capacity=CAPACITY,
    state_rva=hex(DATA),new_runtime_entries=len(runtime)),indent=2))
