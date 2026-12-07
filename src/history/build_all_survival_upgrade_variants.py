"""Retain all enabled Officer unit-upgrade variants in Survival regular pools.

Call the original RandomTypeGroup to preserve its full grouping dictionary and
other card behavior, then append omitted Officer objects with nonzero typeID.
Only the Survival regular-pool call site changes; opening/other modes retain
their existing generators. Equipment exclusions are staged separately via CSV.
"""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,struct,hashlib,shutil,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(source)=='a9695799dd620a353da6bcfb01e29d6f101505bff8409ac4b50166061e83fea4'
pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase
prior=json.loads((OUT/'latest-solo-survival-start-selection.json').read_text(encoding='utf-8-sig'))
assert prior['installed'] and prior['files'][0]['modified_sha256']==sha(source)
CODE=prior['code_rva'];FN=CODE+0x2300;UNWIND=CODE+0x2c00;HOOK=0x1d3185b
last=pe.sections[-1]
assert last.Name.rstrip(b'\0')==b'.mbstart' and last.VirtualAddress==CODE
assert pe.get_data(FN,0x500)==bytes(0x500) and pe.get_data(UNWIND,0x100)==bytes(0x100)
ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
ins=next(cs.disasm(pe.get_data(0x1d2d379,15),BASE+0x1d2d379))
add_method=ins.address+ins.size+ins.operands[1].mem.disp-BASE
assert add_method==0x3e645d0
assert pe.get_data(HOOK,5).hex()=='e840b3ffff'
pro=f'''push r15; lea r15,[rip]; sub r15,{FN+9};
push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'''
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
def call(rva):return f'lea rax,[r15+{rva}]; call rax;'
assembly=pro+f'''
    mov rbp,rdx;
    {call(0x1d2cba0)}
    mov r12,rax;
    xor esi,esi;
    next_item:
    cmp esi,[rbp+0x18]; jge done;
    mov rax,[rbp+0x10]; mov rdi,[rax+rsi*8+0x20]; inc esi;
    test rdi,rdi; jz next_item;
    mov rax,[rdi]; lea rdx,[r15+{0x1c00510}];
    cmp [rax+0x308],rdx; jne next_item;
    mov rcx,rdi; xor edx,edx; {call(0x1c00510)}
    test eax,eax; jle next_item;
    xor ebx,ebx;
    contains_loop:
    cmp ebx,[r12+0x18]; jge append_item;
    mov rax,[r12+0x10]; cmp [rax+rbx*8+0x20],rdi; je next_item;
    inc ebx; jmp contains_loop;
    append_item:
    mov rcx,r12; mov rdx,rdi; mov r8,[r15+{add_method}];
    {call(0x2d90)}
    jmp next_item;
    done: mov rax,r12; {ep}
'''
code=bytes(ks.asm(assembly,addr=BASE+FN)[0]);assert len(code)<0x500
regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
uc=[]
for ins in cs.disasm(code,BASE+FN):
    end=ins.address+ins.size-BASE-FN
    if ins.mnemonic=='push':uc.append((end,regs[ins.op_str]<<4))
    if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':
        uc.append((end,1,0x88//8));pro_end=end;break
codes=b''
for c in reversed(uc):
    codes+=bytes(c[:2])
    if len(c)==3:codes+=struct.pack('<H',c[2])
unwind=bytes([1,pro_end,len(codes)//2,0])+codes
unwind+=b'\0'*(-len(unwind)%4)
directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
old_pdata=pe.get_data(directory.VirtualAddress,directory.Size)
old_runtime=list(struct.iter_unpack('<III',old_pdata))
runtime=sorted(old_runtime+[(FN,FN+len(code),UNWIND)])
pdata=b''.join(struct.pack('<III',*r) for r in runtime)
assert directory.VirtualAddress+directory.Size==last.VirtualAddress+last.Misc_VirtualSize
new_vsize=last.Misc_VirtualSize+len(pdata)-len(old_pdata)
assert new_vsize<=last.SizeOfRawData,'Insufficient padding for an additional unwind entry'
modified=bytearray(source)
patches=[(FN,code),(UNWIND,unwind),(directory.VirtualAddress,pdata),
         (HOOK,bytes(ks.asm(f'call {BASE+FN}',addr=BASE+HOOK)[0]))]
for rva,b in patches:
    off=pe.get_offset_from_rva(rva);modified[off:off+len(b)]=b
struct.pack_into('<I',modified,last.get_field_absolute_offset('Misc_VirtualSize'),new_vsize)
struct.pack_into('<I',modified,directory.get_field_absolute_offset('Size'),len(pdata))
image_size=(last.VirtualAddress+new_vsize+0xfff)//0x1000*0x1000
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),image_size)
allowed=set()
for rva,b in patches:
    off=pe.get_offset_from_rva(rva);allowed.update(range(off,off+len(b)))
for start in [last.get_field_absolute_offset('Misc_VirtualSize'),directory.get_field_absolute_offset('Size'),pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage')]:allowed.update(range(start,start+4))
assert len(modified)==len(source)
assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(source,modified)))
check=pefile.PE(data=bytes(modified))
assert check.get_data(FN,len(code))==code
assert list(struct.iter_unpack('<III',check.get_data(directory.VirtualAddress,len(pdata))))==runtime
assert set(old_runtime).issubset(set(runtime))
csv_record=json.loads((OUT/'latest-removed-splash-shield-csv.json').read_text(encoding='utf-8-sig'))
asset_record=json.loads((OUT/'latest-reinforcement-csv-import.json').read_text(encoding='utf-8-sig'))
assert not csv_record['installed'] and not asset_record['installed']
assert len(asset_record['changes'])==2
assert {(x['object_id'],x['table'],x['id'],x['field']) for x in asset_record['changes']}=={
    (196,'splashEquipmentDatas',13150101,'limitedScene'),(196,'energyShieldEquipmentDatas',13010001,'limitedScene')}
assert asset_record['summary']['changed_objects']==[196]
assert asset_record['csv_sha256']==csv_record['files'][0]['modified_sha256']
run=OUT/'all-survival-upgrade-variants'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
files=[]
for rel,before,after,source_path in [('GameAssembly.dll',source,bytes(modified),ROOT/'GameAssembly.dll')]+[
    (rel,Path(rec['backup']).read_bytes(),Path(rec['staged']).read_bytes(),Path(rec['source']))
    for rel,rec in [('Mechabellum_Data/level0',asset_record['files'][0]),
        ('Mechabellum-Reinforcement-Items-Updated.csv',csv_record['files'][0])]]:
    assert source_path.read_bytes()==before,'Input changed while staging'
    for kind,data in [('backup',before),('staged',after)]:
        path=run/kind/rel;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
    files.append(dict(relative_path=rel,source=str(source_path),backup=str(run/'backup'/rel),staged=str(run/'staged'/rel),original_sha256=sha(before),modified_sha256=sha(after)))
officers=json.loads((OUT/'current-officer-rules.json').read_text(encoding='utf8'))
catalog=[{k:r[k] for k in ['id','typeID','level','limitedScene']} for r in officers if r['typeID']>0 and not r['isTestData'] and set(r['limitedScene'])&{2,3}]
assert len(catalog)==55 and len({r['typeID'] for r in catalog})==27
m=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,scope='Survival solo and co-op regular reinforcement pools',
    files=files,function=dict(rva=FN,bytes=len(code),asm=assembly,unwind_rva=UNWIND),hook=dict(rva=HOOK,stolen=pe.get_data(HOOK,5).hex()),
    list_add_method_rva=add_method,catalog=catalog,changes=asset_record['changes'],csv_changes=csv_record['changes'],
    component_manifests=dict(csv=str(OUT/'latest-removed-splash-shield-csv.json'),asset=str(OUT/'latest-reinforcement-csv-import.json')),
    validation=dict(one_survival_native_call_hook=True,other_native_mods_byte_preserved=True,existing_runtime_entries_preserved=len(old_runtime),
        full_serialization_roundtrip_verified=True,only_two_equipment_scene_lists_changed=True,csv_only_six_requested_cells_changed=True),
    behavior='Original RandomTypeGroup builds grouping metadata and picks normal variants. Restore only missing Officer objects with nonzero TypeID into the returned regular list. Selecting one still removes sibling variants. Disabled items and non-unit group filtering are retained. Remove Survival availability for Explosive Ammo +5m and Portable Shield.')
for p in [run/'manifest.json',OUT/'latest-all-survival-upgrade-variants.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(run/'disassembly.txt').write_text('\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(code,BASE+FN)),encoding='utf8')
print(json.dumps({k:v for k,v in m.items() if k not in ['function','catalog','csv_changes']},indent=2))
