"""Build the version-guarded Sturm specialist, preserving the installed mods."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,copy,hashlib,struct,shutil
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy,pefile,capstone
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
V=json.loads((P/'latest-version-port.json').read_text());S=json.loads((P/'latest-specialist-exclusions.json').read_text())
assert V['installed'] and S['installed']
def sha(b):return hashlib.sha256(b).hexdigest()
def filehash(p):return sha(Path(p).read_bytes())
expected={x['relative_path']:x.get('modified_sha256',x['original_sha256']) for x in V['files']}
expected['Mechabellum_Data/level0']=S['files'][0]['modified_sha256']
assert all(filehash(G/k)==h for k,h in expected.items()),'Current game files differ from the verified installed mods'
R=P/'sturm'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
STURM=20090
files=[]
for rel in ['GameAssembly.dll','Mechabellum_Data/level0','Mechabellum_Data/resources.assets']:
 dest=R/'backup'/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(G/rel,dest)
 assert filehash(dest)==expected[rel]
 files.append(dict(relative_path=rel,source=str(G/rel),backup=str(dest),original_sha256=expected[rel]))
preserved={str(G/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat'):expected['Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat'],
 str(P.parent/'Mechabellum-Reinforcement-Items-Updated.csv'):filehash(P.parent/'Mechabellum-Reinforcement-Items-Updated.csv')}
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(G/'Mechabellum_Data/level0'));asset=next(x.assets_file for x in env.objects if x.assets_file.name=='level0')
gen=Gen(asset.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(V['files'][0]['backup']).read_bytes(),Path(V['files'][3]['source']).read_bytes());env.typetree_generator=gen
obj=asset.objects[168];node=obj._get_typetree_node();before=obj.read_typetree()
assert before==json.loads((Path(S['run'])/'config-after.json').read_text(encoding='utf8'))
after=copy.deepcopy(before);officers={x['id']:x for x in after['officerDatas']};assert STURM not in officers
loc=UnityPy.load(str(G/'Mechabellum_Data/resources.assets'));loc.typetree_generator=gen
locobj=next(x for x in loc.objects if x.path_id==2033 and x.assets_file.name=='resources.assets');locnode=locobj._get_typetree_node();oldloc=locobj.read_typetree();newloc=copy.deepcopy(oldloc)
langs=oldloc['mSource']['mLanguages'];en=next(i for i,x in enumerate(langs) if x['Code']=='en')
terms={x['Term']:x for x in oldloc['mSource']['mTerms']}
names={k:x['Languages'][en] for k,x in terms.items()}
improved=sorted([x for x in after['officerDatas'] if names.get('ConfigData/OfficerData/name_'+str(x['id']),'').startswith('Improved ')],key=lambda x:x['id'])
assert len(improved)==16 and {x['id'] for x in improved}=={30104,30402,30602,30803,31003,31104,31204,31304,31603,31702,31802,31903,32103,32301,32401,33001}
bundle=[officers[20032]]+improved
assert all(not x['canRepeated'] and not x['isTestData'] for x in bundle)
sturm=copy.deepcopy(officers[20035])
sturm.update(id=STURM,name='Sturm',description='Start with Elite Specialist and all 16 Improved unit cards, with their full benefits and drawbacks.',descParams='',
 scope=2,limitedScene=[2],level=2,reactorCore=500)
sturm['lifeChangeRate']['m_rawValue']=0
assert sturm['shopUnitLevel']==0 and sturm['firstRoundSupply']==0 and sturm['typeID']==0
art={k:sturm[k] for k in ['iconName','reinforcePicName','advancePicName','cornerIcon']}
assert art=={k:officers[20035][k] for k in art}
after['officerDatas'].append(sturm)
for field,value in [('name','Sturm'),('description',sturm['description'])]:
 key=f'ConfigData/OfficerData/{field}_{STURM}';assert key not in terms
 t=copy.deepcopy(terms[f'ConfigData/OfficerData/{field}_20035']);t['Term']=key;t['Languages']=[value]*len(t['Languages']);t['Languages_Touch']=[]
 newloc['mSource']['mTerms'].append(t)
raw={pid:o.get_raw_data() for pid,o in asset.objects.items()};obj.save_typetree(after)
stage=R/'staged/Mechabellum_Data/level0';stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
assert [pid for pid,o in ca.objects.items() if o.get_raw_data()!=raw[pid]]==[168]
b=ca.objects[168].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
assert after['officerDatas'][:-1]==before['officerDatas']
la=locobj.assets_file;lraw={pid:o.get_raw_data() for pid,o in la.objects.items()};locobj.save_typetree(newloc)
lstage=R/'staged/Mechabellum_Data/resources.assets';lstage.write_bytes(la.save());le=UnityPy.load(str(lstage));lc=next(iter(le.files.values()))
assert set(lc.objects)==set(lraw) and [pid for pid,o in lc.objects.items() if o.get_raw_data()!=lraw[pid]]==[2033]
b=lc.objects[2033].get_raw_data();assert read_typetree(locnode,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=lc)==newloc
assert newloc['mSource']['mTerms'][:-2]==oldloc['mSource']['mTerms']
(R/'config-after.json').write_text(json.dumps(after),encoding='utf8')

# Native hooks: preserve normal opening choices, replace one with Sturm;
# grant the bundle through the original AddOfficer and pool-selection APIs.
source=(G/'GameAssembly.dll').read_bytes();pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);ks=Ks(KS_ARCH_X86,KS_MODE_64)
align=lambda n,a:(n+a-1)//a*a
CODE=align(pe.OPTIONAL_HEADER.SizeOfImage,0x1000)
addr={n:CODE+i*0x1000 for i,n in enumerate(['solo_human','opening','grant','add_original'])}
blobs={};functions={}
def call(r):return f'lea rax,[r15+{r}]; call rax;'
def pro(r):return f'push r15; lea r15,[rip]; sub r15,{r+9}; push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
def assemble(n,body):
 r=addr[n];code=bytes(ks.asm(pro(r)+body,addr=BASE+r)[0]);assert len(code)<0x1000
 blobs[r]=code;functions[n]=dict(rva=r,bytes=len(code),asm=pro(r)+body)
assemble('solo_human',f'''
 test rcx,rcx; jz no; mov rax,[rcx+0x130]; test rax,rax; jz no;
 mov rdx,[rax+0x30]; test rdx,rdx; jz no;
 cmp dword ptr [rdx+0x58],3; jne no; cmp dword ptr [rdx+0x5c],0; jne no;
 mov rax,[rax+0x88]; test rax,rax; jz no;
 mov rdx,[rax+0x40]; test rdx,rdx; jz no; cmp [rcx+0x140],rdx; jne no;
 mov eax,1; {ep} no: xor eax,eax; {ep}
''')
assemble('opening',f'''
 mov rsi,rbx; {call(0x1d30ea0)} mov rbp,rax;
 mov rcx,rsi; {call(addr['solo_human'])} test al,al; jz done;
 test rbp,rbp; jz done; mov rdi,[rbp+0x10]; test rdi,rdi; jz done;
 mov r12d,[rbp+0x18]; test r12d,r12d; jle done; cmp r12d,[rdi+0x18]; ja done;
 xor r13d,r13d;
 scan: cmp r13d,r12d; jge create; mov rcx,[rdi+r13*8+0x20]; test rcx,rcx; jz next;
 xor edx,edx; {call(0x1818610)} cmp eax,{STURM}; je done;
 next: inc r13d; jmp scan;
 create: mov ecx,{STURM}; xor edx,edx; {call(0x1d0eec0)} test rax,rax; jz done;
 mov [rdi+0x20],rax; lea rcx,[rdi+0x20]; mov rdx,rax; {call(0x3177a0)} inc dword ptr [rbp+0x1c];
 done: mov rax,rbp; {ep}
''')
# The bundle table contains stable IDs and the original type-group IDs.
TABLE=CODE+0x4000
assemble('grant',f'''
 mov rsi,rcx; mov rbx,rdx; mov r12d,r8d; mov r14,r9;
 lea rax,[r15+0x1c3a8c8]; cmp [rsp+0xc8],rax; je fallback;
 test rcx,rcx; jz fallback; test rdx,rdx; jz fallback; test r8d,r8d; jz fallback;
 {call(addr['solo_human'])} test al,al; jz fallback;
 mov rcx,rbx; xor edx,edx; {call(0x1818610)} cmp eax,{STURM}; jne fallback;
 mov rbp,[rsi+0x190]; test rbp,rbp; jz fallback;
 mov rcx,rbp; mov edx,{STURM}; xor r8d,r8d; {call(0x1d0f270)} test rax,rax; jnz done;
 mov rcx,rsi; mov rdx,rbx; mov r8d,r12d; mov r9,r14; {call(addr['add_original'])}
 xor r13d,r13d;
 loop_cards: cmp r13d,{len(bundle)}; jge done;
 lea rdi,[r15+{TABLE}]; mov edx,[rdi+r13*8]; mov rcx,rbp; xor r8d,r8d; {call(0x1d0f270)}
 test rax,rax; jnz clean_pool;
 mov ecx,[rdi+r13*8]; xor edx,edx; {call(0x1d0eec0)} test rax,rax; jz next_card;
 mov rdx,rax; mov rcx,rsi; mov r8d,r12d; xor r9d,r9d; {call(addr['add_original'])}
 clean_pool: mov rcx,rsi; xor edx,edx; {call(0x18f8790)} test rax,rax; jz next_card;
 mov rax,[rax+0x38]; test rax,rax; jz next_card; mov rcx,[rax+0x30]; test rcx,rcx; jz next_card;
 mov edx,[rdi+r13*8]; mov r8d,[rdi+r13*8+4]; xor r9d,r9d; {call(0x1d64070)}
 next_card: inc r13d; jmp loop_cards;
 done: {ep}
 fallback: mov rcx,rsi; mov rdx,rbx; mov r8d,r12d; mov r9,r14; {call(addr['add_original'])} {ep}
''')
assert pe.get_data(0x1c02413,5).hex()=='e888ea1200'
assert pe.get_data(0x1c0ac40,5).hex()=='48895c2408'
assert pe.get_data(0x1c3a8c3,5).hex()=='e87803fdff' # ApplyOfficerSnapshot calls AddOfficer with effect flags 1.
blobs[addr['add_original']]=pe.get_data(0x1c0ac40,5)+bytes(ks.asm(f'jmp {BASE+0x1c0ac45}',addr=BASE+addr['add_original']+5)[0])
hooks=[dict(rva=0x1c02413,stolen=pe.get_data(0x1c02413,5).hex(),target=addr['opening'],call=True),
 dict(rva=0x1c0ac40,stolen=pe.get_data(0x1c0ac40,5).hex(),target=addr['grant'],call=False)]
payload=bytearray(0x5000)
for r,b in blobs.items():payload[r-CODE:r-CODE+len(b)]=b
payload[0x4000:0x4000+8*len(bundle)]=b''.join(struct.pack('<ii',x['id'],x['typeID']) for x in bundle)
unwind_at=0x4800;runtime=[];registers={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
for n,f in functions.items():
 codes=[]
 for ins in cs.disasm(blobs[f['rva']],BASE+f['rva']):
  end=ins.address+ins.size-BASE-f['rva']
  if ins.mnemonic=='push':codes.append((end,registers[ins.op_str]<<4))
  if ins.mnemonic=='sub' and ins.op_str=='rsp, 0x88':codes.append((end,1,0x88//8));pro_end=end;break
 packed=b''.join(bytes(x[:2])+(struct.pack('<H',x[2]) if len(x)==3 else b'') for x in reversed(codes))
 unwind=bytes([1,pro_end,len(packed)//2,0])+packed;unwind+=bytes(-len(unwind)%4)
 payload[unwind_at:unwind_at+len(unwind)]=unwind;runtime.append((f['rva'],f['rva']+f['bytes'],CODE+unwind_at));f['unwind_rva']=CODE+unwind_at;unwind_at+=len(unwind)
payload[unwind_at:unwind_at+4]=bytes([1,5,0,0]);runtime.append((addr['add_original'],addr['add_original']+len(blobs[addr['add_original']]),CODE+unwind_at))
directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];old_runtime=list(struct.iter_unpack('<III',pe.get_data(directory.VirtualAddress,directory.Size)))
all_runtime=sorted(old_runtime+runtime);pdata_rva=CODE+len(payload);pdata=b''.join(struct.pack('<III',*x) for x in all_runtime);payload.extend(pdata)
vsize=len(payload);payload.extend(bytes(-len(payload)%pe.OPTIONAL_HEADER.FileAlignment));modified=bytearray(source)
assert len(modified)==pe.sections[-1].PointerToRawData+pe.sections[-1].SizeOfRawData
rawstart=len(modified);modified.extend(payload);header=pe.sections[-1].get_file_offset()+40
assert header+40<=pe.sections[0].PointerToRawData and source[header:header+40]==bytes(40)
struct.pack_into('<8sIIIIIIHHI',modified,header,b'.mbsturm',vsize,CODE,len(payload),rawstart,0,0,0,0,0x60000020)
struct.pack_into('<H',modified,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+1)
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(CODE+vsize,pe.OPTIONAL_HEADER.SectionAlignment))
struct.pack_into('<I',modified,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+len(payload))
struct.pack_into('<II',modified,directory.get_file_offset(),pdata_rva,len(pdata))
allowed=set()
for h in hooks:
 off=pe.get_offset_from_rva(h['rva']);b=bytes(ks.asm(f'{"call" if h["call"] else "jmp"} {BASE+h["target"]}',addr=BASE+h['rva'])[0]);assert len(b)==5
 modified[off:off+5]=b;allowed.update(range(off,off+5))
for off,size in [(header,40),(pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),2),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),4),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),4),(directory.get_file_offset(),8)]:allowed.update(range(off,off+size))
assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(source,modified)))
check=pefile.PE(data=bytes(modified));assert all(check.get_data(r,len(b))==b for r,b in blobs.items())
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==all_runtime
dst=R/'staged/GameAssembly.dll';dst.write_bytes(modified)
for f in files:
 f['staged']=str(R/'staged'/f['relative_path']);f['modified_sha256']=filehash(f['staged']);assert filehash(f['source'])==f['original_sha256']
for p,h in preserved.items():assert filehash(p)==h
m=dict(run=str(R),game_path=str(G),steam_build=V['steam_build'],installed=False,in_game_tested=False,files=files,preserved_files=preserved,
 officer_id=STURM,portrait_source_id=20035,portrait_references=art,
 bundle=[dict(id=x['id'],name=names['ConfigData/OfficerData/name_'+str(x['id'])],typeID=x['typeID']) for x in bundle],
 scope='Human solo Survival only; one guaranteed starting choice, stock army pairing, no mid-match Sturm offers',
 functions=functions,hooks=hooks,table_rva=TABLE,code_rva=CODE,
 runtime=dict(original_entries=len(old_runtime),new_entries=len(runtime),pdata_rva=pdata_rva),
 validation=dict(asset_roundtrip_equal=True,existing_officers_unchanged=True,existing_localizations_unchanged=True,
 other_asset_objects_byte_identical=True,previous_native_mod_bytes_preserved=True,original_runtime_entries_preserved=True),
 requirements=dict(card_grants=17,include_disabled_improved_cards=True,all_original_drawbacks=True,fortified_all_portrait_references=True,
 grant_once_before_starting_army=True,grants_do_not_consume_choices=True,use_stock_pool_group_removal=True),
 previous_mod_manifest=str(Path(S['run'])/'manifest.json'))
for path in [R/'manifest.json',P/'latest-sturm.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'native-disassembly.txt').write_text('\n\n'.join(n+'\n'+'\n'.join(f'{i.address-BASE:x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(blobs[f['rva']],BASE+f['rva'])) for n,f in functions.items()),encoding='utf8')
print(json.dumps(dict(run=str(R),sturm_id=STURM,portrait=art,bundle=m['bundle'],validation=m['validation']),indent=2))
