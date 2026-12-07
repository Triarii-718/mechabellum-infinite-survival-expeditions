"""Disable OfficerData.preventUnitReinforcements, preserving every other mod."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,copy,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0'
NORMAL_DEATH_KNELL='--normal-death-knell' in sys.argv
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/REL).read_bytes()
expected='20ed2d91c65c273cdd61af2069df0b62c2238d35ab2fbe928d3250e75472373a' if NORMAL_DEATH_KNELL else '58e694dce8613f940eff66848b0a2537ba61226ae0c64694e335051654785d36'
assert sha(source)==expected,'Unexpected configuration; refusing to overwrite'
dll_hash=sha((ROOT/'GameAssembly.dll').read_bytes())
assert dll_hash=='e3ed8f7edda892391cb261026c1a406887c79f15246d21ec13335caae1e869ef'
csv_path=OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv'
csv_hash=sha(csv_path.read_bytes())
category='repeatable-normal-death-knell-drops' if NORMAL_DEATH_KNELL else 'allow-upgraded-unit-drops'
run=OUT/category/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=run/'backup'/REL;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(source)
assert backup.read_bytes()==source
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(ROOT/REL))
obj=next(x for x in env.objects if x.path_id==168 and x.assets_file.name=='level0');asset=obj.assets_file
g=Gen(asset.unity_version,generator='AssetStudio')
g.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),(ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator=g
raw_before={pid:x.get_raw_data() for pid,x in asset.objects.items()}
original=obj.read_typetree();tree=copy.deepcopy(original)
changes=[]
table='unitReinforceDatas' if NORMAL_DEATH_KNELL else 'officerDatas'
field='canRepeated' if NORMAL_DEATH_KNELL else 'preventUnitReinforcements'
for row in tree[table]:
 if NORMAL_DEATH_KNELL:
  selected=bool(set(row['unitID'])&{2001,5201}) and bool(set(row['limitedScene'])&{2,3})
 else:selected=row[field]
 if selected:
  assert row['unitID'],'Unexpected non-unit entry'
  assert row[field] is (False if NORMAL_DEATH_KNELL else True)
  changes.append(dict(id=row['id'],name=row['name'],unit_ids=row['unitID'],before=row[field],after=NORMAL_DEATH_KNELL,round=row.get('activeRound')))
  row[field]=NORMAL_DEATH_KNELL
assert len(changes)==(33 if NORMAL_DEATH_KNELL else 43),len(changes)
assert all(not x['preventUnitReinforcements'] for x in tree['officerDatas'])
assert len(tree['unitReinforceDatas'])==4426
assert next(x for x in tree['unitReinforceRoundPool'] if x['id']==56)['roundGroup']==list(range(2,99,3))
assert all(x['appearCondition']==0 for x in tree['officerDatas'])
# Reversing only the intended flags must reproduce every prior config value.
ids={x['id'] for x in changes};restored=copy.deepcopy(tree)
for row in restored[table]:
 if row['id'] in ids:row[field]=not NORMAL_DEATH_KNELL
assert restored==original,'Unrelated config changed'
obj.save_typetree(tree);stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
check_env=UnityPy.load(str(stage));check=next(x for x in check_env.objects if x.path_id==168 and x.assets_file.name=='level0')
assert set(check.assets_file.objects)==set(raw_before)
changed_objects=[pid for pid,x in check.assets_file.objects.items() if x.get_raw_data()!=raw_before[pid]]
assert changed_objects==[168]
raw=check.get_raw_data();nodes=g.get_nodes_up('GRCore','GameRiver.ConfigDataContainer')
assert read_typetree(nodes,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check.assets_file)==tree
assert (ROOT/REL).read_bytes()==source
assert sha((ROOT/'GameAssembly.dll').read_bytes())==dll_hash and sha(csv_path.read_bytes())==csv_hash
manifest=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
 scope='Existing normal Death Knell unit drops in Survival solo/co-op only' if NORMAL_DEATH_KNELL else 'All shared OfficerData definitions, including unit upgrades and specialists, for offline play',
 files=[dict(relative_path=REL,source=str(ROOT/REL),backup=str(backup),staged=str(stage),original_sha256=sha(source),modified_sha256=sha(stage.read_bytes()))],
 changes=changes,changed_table=table,changed_field=field,preserved_files={'GameAssembly.dll':dll_hash,str(csv_path):csv_hash},
 validation=dict(changed_flags=len(changes),all_blocker_flags_false=True,only_requested_flag_changed=True,
  unit_drops_through_98_preserved=True,unrestricted_upgrade_eligibility_preserved=True,other_asset_objects_byte_identical=True,unity_roundtrip_equal=True))
for p in [run/'manifest.json',OUT/f'latest-{category}.json']:p.write_text(json.dumps(manifest,ensure_ascii=True,indent=2),encoding='utf8')
print(json.dumps({k:v for k,v in manifest.items() if k!='changes'},indent=2))
