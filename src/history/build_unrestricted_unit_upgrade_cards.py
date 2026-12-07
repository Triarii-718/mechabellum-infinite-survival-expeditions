"""Remove the remaining army-share eligibility condition from unit upgrades."""
from pathlib import Path
from datetime import datetime,timezone
import json,sys,copy,hashlib,csv
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum');REL='Mechabellum_Data/level0'
CSV=OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv'
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/REL).read_bytes();assert sha(source)=='d8c519c0aca7f4e1f5ef3e012d25977eecf653e07574bc1a7d4b40d855d97286'
dll_hash=sha((ROOT/'GameAssembly.dll').read_bytes())
assert dll_hash=='e3ed8f7edda892391cb261026c1a406887c79f15246d21ec13335caae1e869ef'
run=OUT/'unrestricted-unit-upgrade-cards'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=run/'backup'/REL;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(source)
csv_backup=run/'backup'/CSV.name;csv_bytes=CSV.read_bytes();csv_backup.write_bytes(csv_bytes)
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(ROOT/REL));obj=next(x for x in env.objects if x.path_id==168 and x.assets_file.name=='level0');asset=obj.assets_file
g=Gen(asset.unity_version,generator='AssetStudio');g.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),(ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes());env.typetree_generator=g
raw_before={pid:x.get_raw_data() for pid,x in asset.objects.items()}
original=obj.read_typetree();tree=copy.deepcopy(original)
changes=[]
for x in tree['officerDatas']:
 if x['appearCondition']==2:
  assert len(x['unitID'])==1 and x['appearConditionParameter']==[0,15]
  changes.append(dict(id=x['id'],unit_id=x['unitID'][0],before=2,after=0))
  x['appearCondition']=0
assert len(changes)==46
ids={x['id'] for x in changes}
with CSV.open(encoding='utf-8-sig',newline='') as f:
 reader=csv.DictReader(f);headers=reader.fieldnames;csv_rows=list(reader)
matches=[x for x in csv_rows if x['SourceTable']=='officerDatas' and int(x['ItemID']) in ids]
assert len(matches)==46 and all(x['AppearCondition']=='2' and x['AppearConditionParameter']=='0;15' for x in matches)
assert len(tree['unitReinforceDatas'])==4426
assert next(x for x in tree['unitReinforceRoundPool'] if x['id']==56)['roundGroup']==list(range(2,99,3))
restored=copy.deepcopy(tree)
for x in restored['officerDatas']:
 if x['id'] in ids:x['appearCondition']=2
assert restored==original,'Unrelated config changes'
obj.save_typetree(tree);stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
e2=UnityPy.load(str(stage));o2=next(x for x in e2.objects if x.path_id==168 and x.assets_file.name=='level0')
assert set(o2.assets_file.objects)==set(raw_before)
assert [pid for pid,x in o2.assets_file.objects.items() if x.get_raw_data()!=raw_before[pid]]==[168]
raw=o2.get_raw_data();nodes=g.get_nodes_up('GRCore','GameRiver.ConfigDataContainer')
assert read_typetree(nodes,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=o2.assets_file)==tree
assert (ROOT/REL).read_bytes()==source and CSV.read_bytes()==csv_bytes
manifest=dict(run=str(run),installed=False,in_game_tested=False,game_path=str(ROOT),scope='Shared unit-upgrade card definitions, all offline modes',
 files=[dict(source=str(ROOT/REL),backup=str(backup),staged=str(stage),original_sha256=sha(source),modified_sha256=sha(stage.read_bytes())),
 dict(source=str(CSV),backup=str(csv_backup),staged=str(run/'staged'/CSV.name),original_sha256=sha(csv_bytes),modified_sha256=None)],
 changes=changes,preserved_files={'GameAssembly.dll':dll_hash},
 validation=dict(changed_card_count=46,only_appearCondition_changed=True,disabled_modes_preserved=True,preventUnitReinforcements_preserved=True,unit_drop_extension_preserved=True,unity_roundtrip_equal=True,other_objects_byte_identical=True))
for p in [run/'manifest.json',OUT/'latest-unrestricted-unit-upgrade-cards.json']:p.write_text(json.dumps(manifest,indent=2),encoding='utf8')
print(json.dumps({k:v for k,v in manifest.items() if k!='changes'},indent=2))
