"""Three-way merge all archived asset mods onto the updated game assets."""
from pathlib import Path
from fractions import Fraction
import sys,json,copy,hashlib,collections
P=Path(__file__).parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
M=json.loads((P/'latest-version-port.json').read_text());R=Path(M['run']);G=Path(M['game_path'])
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  z=super().get_nodes(a.removesuffix('.dll'),n)
  for x in z:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return z
changes=[];conflicts=[]
def merge(base,mod,new,path):
 if mod==base:return copy.deepcopy(new)
 if new==mod:return copy.deepcopy(new)
 if isinstance(base,dict) and isinstance(mod,dict) and isinstance(new,dict):
  result=copy.deepcopy(new)
  for k in set(base)|set(mod):
   if k not in base:
    assert k not in new or new[k]==mod[k],('Added key conflict',path,k)
    result[k]=copy.deepcopy(mod[k]);changes.append(path+'/'+str(k));continue
   if k not in mod:
    assert new.get(k)==base[k],('Removed key conflict',path,k)
    result.pop(k,None);changes.append(path+'/'+str(k));continue
   assert k in new,('Updated game removed changed key',path,k)
   result[k]=merge(base[k],mod[k],new[k],path+'/'+str(k))
  return result
 if isinstance(base,list) and isinstance(mod,list) and isinstance(new,list):
  key=next((key for key in ['id','Term'] if base and all(isinstance(x,dict) and key in x for x in base+mod+new)
            and all(len({x[key] for x in xs})==len(xs) for xs in [base,mod,new])),None)
  if key:
   bm={x[key]:x for x in base};mm={x[key]:x for x in mod};nm={x[key]:x for x in new}
   result=[]
   for row in new:
    ident=row[key]
    if ident not in bm:result.append(copy.deepcopy(row));continue
    if ident not in mm:
     assert row==bm[ident],('Removed row conflict',path,ident)
     changes.append(path+'/'+str(ident)+'/removed');continue
    result.append(merge(bm[ident],mm[ident],row,path+'/'+str(ident)))
   for row in mod:
    ident=row[key]
    if ident not in bm:
     assert ident not in nm or nm[ident]==row,('New row ID conflict',path,ident)
     if ident not in nm:result.append(copy.deepcopy(row));changes.append(path+'/'+str(ident)+'/added')
    elif ident not in nm and row!=bm[ident]:raise AssertionError(('Updated game removed modded row',path,ident))
   return result
 if new!=base:
  conflicts.append(path);raise AssertionError(('Three-way merge conflict',path,base,mod,new))
 changes.append(path)
 return copy.deepcopy(mod)
oldtech=json.loads((P/'latest-all-tech-mod.json').read_text(encoding='utf-8-sig'))
late=json.loads((P/'latest-late-experimental-death-knell-drops.json').read_text(encoding='utf-8-sig'))
sources=[('Mechabellum_Data/level0',Path(oldtech['vanilla_backup']),Path(late['files'][0]['staged'])),
 ('Mechabellum_Data/resources.assets',Path(late['files'][1]['backup']),Path(late['files'][1]['staged']))]
g=None;reports=[]
for rel,base_path,mod_path in sources:
 ne=UnityPy.load(str(G/rel));new_asset=next(x.assets_file for x in ne.objects if x.assets_file.name==Path(rel).name)
 if g is None:
  g=Gen(new_asset.unity_version,generator='AssetStudio')
  g.load_il2cpp((G/'GameAssembly.dll').read_bytes(),(G/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
 ne.typetree_generator=g
 be=UnityPy.load(str(base_path));me=UnityPy.load(str(mod_path))
 ba=next(iter(be.files.values()));ma=next(iter(me.files.values()))
 assert hasattr(ba,'objects') and hasattr(ma,'objects')
 modified_ids=[pid for pid,x in ma.objects.items() if pid not in ba.objects or x.get_raw_data()!=ba.objects[pid].get_raw_data()]
 assert set(ba.objects)==set(ma.objects)
 new_raw={pid:x.get_raw_data() for pid,x in new_asset.objects.items()}
 object_reports=[];merged_objects={}
 for pid in modified_ids:
  obj=new_asset.objects[pid];node=obj._get_typetree_node()
  def decode(obj):
   raw=obj.get_raw_data();return read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=obj.assets_file)
  b=decode(ba.objects[pid]);old=decode(ma.objects[pid]);new=decode(obj)
  before=len(changes);merged=merge(b,old,new,f'{rel}/{pid}')
  if rel.endswith('level0') and pid==168:
   # Replace only the old budget progression, preserving every other mod.
   rules=merged['surviveDatas'];assert len(rules)==800
   original=json.loads((P/'ConfigDataContainer.json').read_text(encoding='utf8'))
   ratios=[Fraction(7,10),Fraction(7,5),Fraction(6,5)];budgets={}
   for d in range(1,9):
    bs={x['roundCount']:x['upgradeSupply'] for x in original['surviveDatas'] if x['difficulty']==d};end=len(bs)
    for r in range(end+1,101):bs[r]=int(Fraction(bs[r-1])*ratios[(r-end-1)%3]+Fraction(1,2))
    for r,v in bs.items():budgets[d,r]=v
   for rule in rules:rule['upgradeSupply']=budgets[rule['difficulty'],rule['roundCount']]
   assert all(0<v<2**31 for v in budgets.values())
   assert all(budgets[d,r]<=budgets[d+1,r] for d in range(1,8) for r in range(1,101))
   assert all(x['maxRound']==100 for x in merged['surviveDifficultySettings'])
   assert len([x for x in merged['unitReinforceDatas'] if 4001 in x['unitID'] and x['activeRound']>=11 and set(x['limitedScene'])&{2,3}])==30
   assert all(x['durability']==-1 for x in merged['surviveUnitDatas'])
   (R/'merged-config.json').write_text(json.dumps(merged,ensure_ascii=True),encoding='utf8')
  obj.save_typetree(merged);merged_objects[pid]=(merged,node)
  object_reports.append(dict(path_id=pid,merged_change_count=len(changes)-before))
 stage=R/'staged'/rel;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(new_asset.save())
 ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()))
 assert set(ca.objects)==set(new_raw)
 actual_changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=new_raw[pid]]
 assert actual_changed==modified_ids
 for pid,(expected,node) in merged_objects.items():
  raw=ca.objects[pid].get_raw_data();decoded=read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=ca)
  assert decoded==expected
 reports.append(dict(relative_path=rel,changed_objects=object_reports,staged=str(stage),modified_sha256=hashlib.sha256(stage.read_bytes()).hexdigest(),roundtrip_equal=True))
(R/'asset-port-report.json').write_text(json.dumps(dict(files=reports,changes=changes,conflicts=conflicts),indent=2),encoding='utf8')
print(json.dumps(dict(files=reports,merge_changes=len(changes),merge_conflicts=len(conflicts)),indent=2))
