"""Stage one reroll, random Sturm selection and the approved 28-card bundle."""
from pathlib import Path
from datetime import datetime,timezone
import copy,hashlib,json,shutil,struct,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy,pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
prev=json.loads((P/'latest-level99-rank-art.json').read_text());assert prev['installed']
G=Path(prev['game_path']);expected={f['source']:f['modified_sha256'] for f in prev['files']};expected.update(prev['preserved_files'])
assert all(sha(p)==h for p,h in expected.items()),'Installed baseline changed'
R=P/'opening-reroll-and-sturm'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
files=[]
for rel in ['GameAssembly.dll','Mechabellum_Data/level0','Mechabellum_Data/resources.assets']:
 backup=R/'backup'/rel;backup.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(G/rel,backup)
 assert sha(backup)==expected[str(G/rel)]
 files.append(dict(relative_path=rel,source=str(G/rel),backup=str(backup),original_sha256=sha(backup)))
source=Path(files[0]['backup']).read_bytes();b=bytearray(source);pe=pefile.PE(data=source)
BASE=pe.OPTIONAL_HEADER.ImageBase;ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
edits=[]
def edit(rva,old,new,label):
 off=pe.get_offset_from_rva(rva);assert len(old)==len(new) and b[off:off+len(old)]==old,label
 b[off:off+len(new)]=new;edits.append(dict(rva=rva,offset=off,before=old.hex(),after=new.hex(),label=label))
bonus=json.loads((P/'latest-native-reroll-bonuses.json').read_text());maximum=bonus['functions']['max_wrap']
assert pe.get_data(maximum['rva'],maximum['bytes'])==bytes(ks.asm(maximum['asm'],addr=BASE+maximum['rva'])[0])
ins=next(x for x in cs.disasm(pe.get_data(maximum['rva'],maximum['bytes']),maximum['rva']) if x.mnemonic=='add' and x.op_str=='eax, 0x3e8')
edit(ins.address,ins.bytes,bytes.fromhex('83c0019090'),'Survival base rerolls 1000 -> 1; native card bonus retained')
sturm=json.loads((P/'latest-sturm.json').read_text());grant=sturm['functions']['grant'];original_grant=bytes(ks.asm(grant['asm'],addr=BASE+grant['rva'])[0]);assert pe.get_data(grant['rva'],len(original_grant))==original_grant
selected=[30201,30302,30502,30702,30902,31402,31503,32501,32602,32701,32801]
new_grant=bytes(ks.asm(grant['asm'].replace('cmp r13d,17;','cmp r13d,28;'),addr=BASE+grant['rva'])[0]);assert len(new_grant)==len(original_grant)
for offset,(x,y) in enumerate(zip(original_grant,new_grant)):
 if x!=y:edit(grant['rva']+offset,bytes([x]),bytes([y]),'Sturm bundle loop 17 -> 28 cards')
edit(0x1c02413,bytes(ks.asm(f'call {BASE+sturm["functions"]["opening"]["rva"]}',addr=BASE+0x1c02413)[0]),
 bytes(ks.asm(f'call {BASE+0x1d30ea0}',addr=BASE+0x1c02413)[0]),'Remove guaranteed Sturm replacement; use ordinary opening officer list')
v=json.loads((P/'latest-version-port.json').read_text())
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(G/'Mechabellum_Data/level0'));asset=next(iter(env.files.values()))
gen=Gen(asset.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());env.typetree_generator=gen
obj=asset.objects[168];node=obj._get_typetree_node();before=obj.read_typetree();after=copy.deepcopy(before)
officers={x['id']:x for x in before['officerDatas']};bundle=sturm['bundle']+[dict(id=n,typeID=officers[n]['typeID']) for n in selected]
assert len(bundle)==28 and len({x['id'] for x in bundle})==28
assert len({x['typeID'] for x in bundle if x['typeID']})==27
assert all(officers[n]['scope']==1 and 2 in officers[n]['limitedScene'] and not officers[n]['isTestData'] for n in selected)
table=sturm['table_rva'];oldtable=b''.join(struct.pack('<ii',x['id'],x['typeID']) for x in sturm['bundle'])
assert pe.get_data(table,len(oldtable))==oldtable
extra=b''.join(struct.pack('<ii',x['id'],x['typeID']) for x in bundle[17:]);assert pe.get_data(table+len(oldtable),len(extra))==bytes(len(extra))
edit(table+len(oldtable),bytes(len(extra)),extra,'Append 11 approved unit cards to Sturm bundle table')
description='Start with Elite Specialist and 27 unit-upgrade cards, including all 16 Improved cards. Full bonuses and drawbacks apply.'
next(x for x in after['officerDatas'] if x['id']==20090)['description']=description
def save_asset(a,original,node,objid,tree,target):
 hashes={pid:hashlib.sha256(o.get_raw_data()).hexdigest() for pid,o in a.objects.items()}
 a.objects[objid].save_typetree(tree);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(a.save())
 ce=UnityPy.load(str(target));ca=next(iter(ce.files.values()))
 assert set(ca.objects)==set(hashes)
 assert [pid for pid,o in ca.objects.items() if hashlib.sha256(o.get_raw_data()).hexdigest()!=hashes[pid]]==[objid]
 raw=ca.objects[objid].get_raw_data();assert read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=ca)==tree
save_asset(asset,before,node,168,after,R/'base-staged/Mechabellum_Data/level0')
loc=UnityPy.load(str(G/'Mechabellum_Data/resources.assets'));loc.typetree_generator=gen;lo=next(x for x in loc.objects if x.path_id==2033 and x.assets_file.name=='resources.assets');oldloc=lo.read_typetree();newloc=copy.deepcopy(oldloc)
en=next(j for j,x in enumerate(oldloc['mSource']['mLanguages']) if x['Code']=='en')
names={x['Term']:x['Languages'][en] for x in oldloc['mSource']['mTerms']}
for row in newloc['mSource']['mTerms']:
 if row['Term']=='ConfigData/OfficerData/description_20090':row['Languages']=[description]*len(row['Languages'])
save_asset(lo.assets_file,oldloc,lo._get_typetree_node(),2033,newloc,R/'base-staged/Mechabellum_Data/resources.assets')
for x in bundle:x['name']=names.get('ConfigData/OfficerData/name_'+str(x['id']),x.get('name','?'))
stage=R/'base-staged/GameAssembly.dll';stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(b)
for f in files:f.update(staged=str(R/'base-staged'/f['relative_path']),modified_sha256=sha(R/'base-staged'/f['relative_path']))
assert all(sha(p)==h for p,h in expected.items())
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,base_only=True,
 previous_manifest=str(Path(prev['run'])/'manifest.json'),files=files,
 preserved_files={p:h for p,h in expected.items() if p not in [f['source'] for f in files]},
 edits=edits,bundle=bundle,added_cards=bundle[17:],base_refresh_count=1,
 guarantee_removed=True,sturm_table_rva=table,sturm_grant_rva=grant['rva'],
 validation=dict(backup_verified=True,asset_roundtrip_equal=True,only_sturm_description_changed_in_assets=True,
 existing_reroll_bonus_calculation_preserved=True,all_other_mods_preserved=True))
for path in [P/'latest-opening-reroll-and-sturm.json',R/'base-manifest.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),bundle_cards=len(bundle),additional_cards=bundle[17:]),indent=2))
