"""Extend Survival's authored unit drops with exact copies of round 17."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,copy,hashlib,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0'
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/REL).read_bytes()
assert sha(source)=='ce764cf97f699599879dba8689debc22d5b66c38e2663e4db37003164e620ae9'
dll=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(dll)=='e3ed8f7edda892391cb261026c1a406887c79f15246d21ec13335caae1e869ef'
run=OUT/'survival-unit-drops-98'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=run/'backup'/REL;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(source)
assert sha(backup.read_bytes())==sha(source)
class Generator(TypeTreeGenerator):
 def get_nodes(self,assembly,fullname):
  nodes=super().get_nodes(assembly.removesuffix('.dll'),fullname)
  for n in nodes:
   if n.m_Name=='m_Enabled' and n.m_Level==1:n.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(ROOT/REL))
target=next(o for o in env.objects if o.path_id==168 and o.assets_file.name=='level0')
asset=target.assets_file
gen=Generator(asset.unity_version,generator='AssetStudio')
gen.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
 (ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator=gen
before_raw={pid:o.get_raw_data() for pid,o in asset.objects.items()}
original=target.read_typetree();tree=copy.deepcopy(original)
schedule=next(x for x in tree['unitReinforceRoundPool'] if x['id']==56)
assert schedule['limitedScene']==[2,3]
assert schedule['roundGroup']==[2,5,8,11,14,17]
assert schedule['giveUpSupply']==[100,250,400,550,700,850]
assert schedule['supplyRound']==40
templates=[x for x in tree['unitReinforceDatas'] if x['activeRound']==17 and set(x['limitedScene'])&{2,3}]
assert len(templates)==102 and all(x['limitedScene']==[2,3] and not x['isAsynBattle'] for x in templates)
added_rounds=list(range(20,99,3));assert len(added_rounds)==27 and added_rounds[-1]==98
schedule['roundGroup'].extend(added_rounds)
schedule['giveUpSupply'].extend([850]*len(added_rounds))
# A formerly dormant rule replaces a unit offer with money from round 40.
# Keep later drops equivalent to round 17 throughout the 100-round mode.
schedule['supplyRound']=101
all_ids={x['id'] for v in original.values() if isinstance(v,list) for x in v if isinstance(x,dict) and isinstance(x.get('id'),int)}
mapping=[]
for round_no in added_rounds:
 for index,t in enumerate(templates):
  new_id=700000000+round_no*1000+index
  assert new_id not in all_ids and new_id<2**31
  all_ids.add(new_id)
  new=copy.deepcopy(t);new['id']=new_id;new['activeRound']=round_no
  tree['unitReinforceDatas'].append(new)
  mapping.append(dict(round=round_no,template_id=t['id'],new_id=new_id))
assert len(mapping)==2754
assert len({x['id'] for x in tree['unitReinforceDatas']})==len(tree['unitReinforceDatas'])
# Validate every round, the skip-reward index, and exact template equivalence.
def normalized(x):return {k:v for k,v in x.items() if k not in ['id','activeRound']}
canonical=collections.Counter(json.dumps(normalized(x),sort_keys=True) for x in templates)
for r in range(1,101):
 rows=[x for x in tree['unitReinforceDatas'] if x['activeRound']==r and set(x['limitedScene'])&{2,3}]
 if r in added_rounds:
  assert len(rows)==102
  assert collections.Counter(json.dumps(normalized(x),sort_keys=True) for x in rows)==canonical
 if r in schedule['roundGroup']:
  assert rows,f'Empty unit-drop round {r}'
  assert 0<=schedule['roundGroup'].index(r)<len(schedule['giveUpSupply'])
 assert (r in schedule['roundGroup'])==(r>=2 and r%3==2)
 assert r<schedule['supplyRound']
assert tree['unitReinforceDatas'][:len(original['unitReinforceDatas'])]==original['unitReinforceDatas']
restored=copy.deepcopy(tree)
restored['unitReinforceDatas']=original['unitReinforceDatas']
restored['unitReinforceRoundPool']=original['unitReinforceRoundPool']
assert restored==original,'Unrelated game configuration changed'
assert [x for x in tree['unitReinforceRoundPool'] if x['id']!=56]==[x for x in original['unitReinforceRoundPool'] if x['id']!=56]
target.save_typetree(tree)
stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
check_env=UnityPy.load(str(stage))
check=next(o for o in check_env.objects if o.path_id==168 and o.assets_file.name=='level0')
assert set(check.assets_file.objects)==set(before_raw)
changed=[pid for pid,o in check.assets_file.objects.items() if o.get_raw_data()!=before_raw[pid]]
assert changed==[168]
raw=check.get_raw_data();node=gen.get_nodes_up('GRCore','GameRiver.ConfigDataContainer')
decoded=read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check.assets_file)
assert decoded==tree,'Serialized configuration failed roundtrip'
assert (ROOT/REL).read_bytes()==source and (ROOT/'GameAssembly.dll').read_bytes()==dll
manifest=dict(run=str(run),installed=False,in_game_tested=False,game_path=str(ROOT),
 files=[dict(relative_path=REL,source=str(ROOT/REL),backup=str(backup),staged=str(stage),original_sha256=sha(source),modified_sha256=sha(stage.read_bytes()))],
 scope='Survival solo and co-op, all difficulties',source_round=17,source_pool_entries=102,added_rounds=added_rounds,
 schedule=schedule['roundGroup'],added_definitions=len(mapping),late_skip_reward=850,supply_replacement_threshold=101,
 preserved_files={'GameAssembly.dll':sha(dll)},
 validation={'all_100_rounds_checked':True,'late_pools_exact_template_copies':True,'unique_new_ids':True,'skip_reward_indices_valid':True,'unity_roundtrip_equal':True,'changed_asset_objects':changed,'only_unit_drop_tables_changed':True})
for path in [run/'manifest.json',OUT/'latest-survival-unit-drops-98.json']:path.write_text(json.dumps(manifest,indent=2),encoding='utf8')
(run/'entry-mapping.json').write_text(json.dumps(mapping,indent=2))
print(json.dumps(manifest,indent=2))
