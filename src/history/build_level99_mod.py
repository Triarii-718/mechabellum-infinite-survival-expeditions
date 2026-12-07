"""Build level 99 from the current installed mods; installation is separate."""
from pathlib import Path
from datetime import datetime,timezone
from decimal import Decimal,localcontext,ROUND_HALF_UP
import json,sys,hashlib,copy,struct,shutil
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy,pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
prev=json.loads((P/'latest-no-friendly-fire-flags.json').read_text());assert prev['installed']
expected={f['source']:f['modified_sha256'] for f in prev['files']};expected.update(prev['preserved_files'])
assert all(sha(p)==h for p,h in expected.items()),'Installed files changed independently'
v=json.loads((P/'latest-version-port.json').read_text());xp=json.loads((P/'level99-xp-progression.json').read_text());assert xp['row_count']==101
R=P/'unit-level-99'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
files=[]
for rel in ['GameAssembly.dll','Mechabellum_Data/level0']:
 backup=R/'backup'/rel;backup.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(G/rel,backup);assert sha(backup)==expected[str(G/rel)]
 files.append(dict(relative_path=rel,source=str(G/rel),backup=str(backup),original_sha256=sha(backup)))
preserved={p:h for p,h in expected.items() if p not in [f['source'] for f in files]}
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(G/'Mechabellum_Data/level0'));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
trees={pid:a.objects[pid].read_typetree() for pid in [168,182,193,196]};before=copy.deepcopy(trees);raw={pid:x.get_raw_data() for pid,x in a.objects.items()}
attrs=trees[168]['attributeUpgradeDatas'];assert [x['level'] for x in attrs]==list(range(1,10))
for level in range(10,100):
 row=copy.deepcopy(attrs[-1]);row.update(id=level,level=level,lifeRating={'m_rawValue':level*(1<<32)},damageRating={'m_rawValue':level*(1<<32)});attrs.append(row)
audit=json.loads((P/'level99-complete-array-audit.json').read_text());array_changes=[]
with localcontext() as ctx:
 ctx.prec=50
 for pid_s,records in audit.items():
  pid=int(pid_s)
  for rec in records:
   row=next(x for x in trees[pid][rec['table']] if x['id']==rec['id']);old=copy.deepcopy(row[rec['field']]);assert len(old)==9 and rec['linear']
   fixed=isinstance(old[0],dict);vals=[x['m_rawValue'] if fixed else x for x in old];step=Decimal(vals[-1]-vals[0])/8
   assert all(abs(Decimal(val)-(Decimal(vals[0])+i*step))<=4 for i,val in enumerate(vals)),rec
   for level in range(10,100):
    val=int((Decimal(vals[0])+(level-1)*step).to_integral_value(rounding=ROUND_HALF_UP))
    assert -(1<<63)<=val<(1<<63) if fixed else -(1<<31)<=val<(1<<31)
    row[rec['field']].append({'m_rawValue':val} if fixed else val)
   assert row[rec['field']][:9]==old
   array_changes.append(dict(object_id=pid,table=rec['table'],id=rec['id'],field=rec['field'],before=old,after_count=99,last=row[rec['field']][-1]))
assert len(array_changes)==119
restored=copy.deepcopy(trees);restored[168]['attributeUpgradeDatas']=before[168]['attributeUpgradeDatas']
for ch in array_changes:next(x for x in restored[ch['object_id']][ch['table']] if x['id']==ch['id'])[ch['field']]=ch['before']
assert restored==before,'An unrelated config field changed'
for row in xp['unit_progressions']:
 original=next(x for x in trees[168]['mechExpDatas'] if x['id']==row['id'])
 assert all(row['costs'][str(i)]==original[f'upgradeLv{i}'] for i in range(2,10))
nodes={pid:a.objects[pid]._get_typetree_node() for pid in trees}
for pid,tree in trees.items():a.objects[pid].save_typetree(tree)
stage=R/'staged/Mechabellum_Data/level0';stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[168,182,193,196]
for pid,tree in trees.items():
 b=ca.objects[pid].get_raw_data();assert read_typetree(nodes[pid],EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==tree
(R/'config-after.json').write_text(json.dumps(trees[168]),encoding='utf8');(R/'extended-data.json').write_text(json.dumps({str(k):val for k,val in trees.items() if k!=168}),encoding='utf8')
(R/'array-changes.json').write_text(json.dumps(array_changes,indent=2),encoding='utf8');(R/'xp-progression.json').write_text(json.dumps(xp,indent=2),encoding='utf8')

# Append leaf code and immutable XP rows inside the existing final executable
# section: its header table is full, so adding another PE section is unsafe.
source=(G/'GameAssembly.dll').read_bytes();pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase;last=pe.sections[-1]
assert last.Name.rstrip(b'\0')==b'.mbsturm' and last.Characteristics&0x20000000
assert len(source)==last.PointerToRawData+last.SizeOfRawData and pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size==0
CODE=last.VirtualAddress+last.SizeOfRawData;TABLE=CODE+0x1000;sorted_xp=sorted(xp['unit_progressions'],key=lambda x:x['id']);N=len(sorted_xp);XPOFF=(N*4+15)&~15
table=bytearray(XPOFF+N*90*4)
for index,row in enumerate(sorted_xp):
 struct.pack_into('<i',table,index*4,row['id'])
 for level in range(10,100):struct.pack_into('<i',table,XPOFF+index*360+(level-10)*4,row['costs'][str(level)])
ks=Ks(KS_ARCH_X86,KS_MODE_64)
asm=f'''cmp edx,9; jl original; test rcx,rcx; jz original;
 mov r8d,[rcx+0x10]; lea r9,[rip]; sub r9,{CODE+19};
 lea r9,[r9+{TABLE}]; xor eax,eax; mov r10d,{N};
 search: cmp eax,r10d; jge original; mov r11d,eax; add r11d,r10d; shr r11d,1;
 cmp dword ptr [r9+r11*4],r8d; je found; jl higher;
 mov r10d,r11d; jmp search;
 higher: lea eax,[r11+1]; jmp search;
 found: mov r8d,98; cmp edx,r8d; cmovl r8d,edx; sub r8d,9;
 imul r11d,r11d,360; add r9,r11; add r9,{XPOFF}; mov eax,[r9+r8*4]; ret;
 original: mov r8d,edx; xor r9d,r9d; jmp {BASE+0x1c86686};'''
# Replace the position-independent base sequence with a direct RIP-relative
# reference to TABLE, avoiding assumptions about instruction lengths.
asm=asm.replace(f'lea r9,[rip]; sub r9,{CODE+19};\n lea r9,[r9+{TABLE}];',f'lea r9,[rip+0];')
code=bytearray(ks.asm(asm,addr=BASE+CODE)[0]);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
lea=next(i for i in cs.disasm(bytes(code),BASE+CODE) if i.mnemonic=='lea' and i.op_str.startswith('r9, [rip'))
struct.pack_into('<i',code,lea.address-(BASE+CODE)+3,(BASE+TABLE)-(lea.address+lea.size))
assert len(code)<0x1000
count_rva=CODE+0x200;count_code=bytes(ks.asm('mov eax,99; ret',addr=BASE+count_rva)[0])
payload=bytearray(0x1000+len(table));payload[:len(code)]=code;payload[0x200:0x200+len(count_code)]=count_code;payload[0x1000:]=table
virtual_size=last.SizeOfRawData+len(payload);payload.extend(bytes(-len(payload)%pe.OPTIONAL_HEADER.FileAlignment));modified=bytearray(source)+payload
edits=[];allowed=set()
def edit(rva,old,new,label):
 off=pe.get_offset_from_rva(rva);assert source[off:off+len(old)]==old,(label,hex(rva),source[off:off+len(old)].hex(),old.hex())
 assert len(old)==len(new);modified[off:off+len(new)]=new;allowed.update(range(off,off+len(new)));edits.append(dict(rva=rva,before=old.hex(),after=new.hex(),label=label))
for rva,register in [(0x1c0645e,'eax'),(0x1c0646a,'ecx'),(0x1c06881,'eax'),(0x1c06898,'eax'),(0x1c070a3,'ebx'),(0x1c6b214,'eax'),(0x1c901a1,'esi'),(0x1c90294,'esi'),(0x1c0801c,'ebp'),(0x1c06ae2,'ecx'),(0x1c16948,'ecx'),(0x1ccfc2e,'edx'),(0x1ccf975,'edx')]:
 edit(rva,bytes(ks.asm(f'mov {register},8')[0]),bytes(ks.asm(f'mov {register},98')[0]),'Level bound / promotion comparison')
for rva in [0x1c070e5,0x1c1c3d6,0x1cdc198]:edit(rva,bytes.fromhex('83f808'),bytes.fromhex('83f862'),'Level refresh / stat-row / map promotion validation upper bound')
from level99_promotion_sites import SITES
for rva,register,entry,size,label in SITES:
 edit(rva,bytes(ks.asm(f'mov {register},8')[0]),bytes(ks.asm(f'mov {register},98')[0]),label+' next-level bonus comparison')
edit(0x1c90377,bytes.fromhex('837b6808'),bytes.fromhex('837b6862'),'Technology activation-level validation')
edit(0x1a3f789,bytes.fromhex('0f8e'),bytes.fromhex('0f8c'),'Highest rank badge fallback includes first missing rank')
edit(0x1c86680,bytes.fromhex('448bc24533c9'),bytes(ks.asm(f'jmp {BASE+CODE}',addr=BASE+0x1c86680)[0])+b'\x90','XP requirements for target levels 10 through 99')
old_count=pe.get_data(0x1c6cec1,5);assert old_count[0]==0xe9
edit(0x1c6cec1,old_count,bytes(ks.asm(f'jmp {BASE+count_rva}',addr=BASE+0x1c6cec1)[0]),'Unit level count 99; original prologue/unwind preserved')
headers=[(last.get_field_absolute_offset('Misc_VirtualSize'),virtual_size),(last.get_field_absolute_offset('SizeOfRawData'),last.SizeOfRawData+len(payload)),
 (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),(last.VirtualAddress+virtual_size+pe.OPTIONAL_HEADER.SectionAlignment-1)//pe.OPTIONAL_HEADER.SectionAlignment*pe.OPTIONAL_HEADER.SectionAlignment),
 (pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+len(payload))]
for off,value in headers:struct.pack_into('<I',modified,off,value);allowed.update(range(off,off+4))
assert all(x==y or i in allowed for i,(x,y) in enumerate(zip(source,modified))),'Unexpected native change'
check=pefile.PE(data=bytes(modified));assert len(check.sections)==len(pe.sections)
assert check.get_data(CODE,len(code))==code and check.get_data(TABLE,len(table))==table
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];assert check.get_data(d.VirtualAddress,d.Size)==pe.get_data(d.VirtualAddress,d.Size),'Existing exception tables changed'
dst=R/'staged/GameAssembly.dll';dst.write_bytes(modified)
for f in files:f.update(staged=str(R/'staged'/f['relative_path']),modified_sha256=sha(R/'staged'/f['relative_path']))
assert all(sha(p)==h for p,h in expected.items())
validation=dict(asset_roundtrip_equal=True,changed_asset_objects=changed,first_nine_levels_exact=True,extended_bonus_arrays=119,
 all_other_config_fields_preserved=True,all_prior_native_bytes_preserved_except_documented_edits=True,
 existing_unwind_tables_unchanged=True,new_code_leaf_only=True,xp_rows=101,game_files_unchanged=True)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,level_cap=99,internal_cap=98,files=files,preserved_files=preserved,
 previous_manifest=str(Path(prev['run'])/'manifest.json'),edits=edits,code_rva=CODE,code_size=len(code),count_rva=count_rva,xp_table_rva=TABLE,
 xp_table_rows=N,xp_values_offset=XPOFF,xp_row_stride=360,functions=dict(xp_getter=dict(rva=CODE,bytes=len(code),asm=asm)),validation=validation,
 pending_technology_shutdown_fix='Keep deferred; rebase against installed level-99 files after installation.')
for p in [R/'manifest.json',P/'latest-unit-level-99.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'native-disassembly.txt').write_text('\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(bytes(code),BASE+CODE)),encoding='utf8')
print(json.dumps(dict(run=str(R),staged=True,validation=validation,native_edits=len(edits),files=files),indent=2))
