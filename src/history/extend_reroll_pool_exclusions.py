"""Add the requested equipment exclusions to the pending reroll/portrait patch."""
from pathlib import Path
import sys,json,hashlib,copy
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
pointer=P/'latest-native-reroll-bonuses.json';m=json.loads(pointer.read_text());assert not m['installed'];R=Path(m['run'])
v=json.loads((P/'latest-version-port.json').read_text());G=Path(m['game_path']);file=m['files'][1];stage=Path(file['staged'])
assert hashlib.sha256(stage.read_bytes()).hexdigest()==file['modified_sha256']
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(stage));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'));gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[196];node=o._get_typetree_node();before=o.read_typetree();after=copy.deepcopy(before);ids={13030005:'Haste Module',13030016:'Haste Module',13020001:'Nano Repair Kit',13020002:'Nano Repair Kit',1308001:'Anti-Interference Module',1305003:'Photon Coating',1305013:'Photon Coating',13030004:'Enhancement Module',13030015:'Enhancement Module'}
changes=[];found=[]
for table,rows in after.items():
 if not isinstance(rows,list):continue
 for row in rows:
  if not isinstance(row,dict) or row.get('id') not in ids:continue
  ident=row['id'];modes=row['limitedScene'];assert modes,'Expected explicit mode allow-list'
  new=[x for x in modes if x not in [2,3]];assert new
  found.append(dict(id=ident,name=ids[ident],table=table,already_excluded=new==modes))
  if modes!=new:
   changes.append(dict(object_id=196,table=table,id=ident,name=ids[ident],field='limitedScene',before=modes.copy(),after=new));row['limitedScene']=new
assert {x['id'] for x in found}==set(ids) and len(changes) in [1,5]
raw={pid:x.get_raw_data() for pid,x in a.objects.items()};o.save_typetree(after);stage.write_bytes(a.save());check=UnityPy.load(str(stage));ca=next(iter(check.files.values()))
assert set(ca.objects)==set(raw) and [pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]]==[196]
b=ca.objects[196].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
restored=copy.deepcopy(after)
for ch in changes:next(x for x in restored[ch['table']] if x['id']==ch['id'])['limitedScene']=ch['before']
assert restored==before
previous=m.get('pool_exclusions',{});old_matches={x['id']:x for x in previous.get('matches',[])}
file['modified_sha256']=hashlib.sha256(stage.read_bytes()).hexdigest();m['pool_exclusions']=dict(scope='Survival solo and co-op',matches=[old_matches.get(x['id'],x) for x in found],changes=previous.get('changes',[])+changes)
m['validation']['requested_equipment_exclusions_verified']=True
(R/'equipment-after.json').write_text(json.dumps(after),encoding='utf8')
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(excluded_cards=found,changed_entries=len(changes),roundtrip_verified=True),indent=2))
