"""Copy Survival's rank-9 unit 4001 drop into every unit round 11 through 98."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,copy,hashlib,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0';LOC='Mechabellum_Data/resources.assets'
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/REL).read_bytes();locale_source=(ROOT/LOC).read_bytes()
assert sha(source)=='49ffe93a829adfd6f294d8d0ff9aaa88b30fa255ea04043e769618940cd07ac9'
equal=json.loads((OUT/'latest-equal-type-first-survival-unit-drop.json').read_text(encoding='utf-8-sig'))
assert equal['installed']
dll=(ROOT/'GameAssembly.dll').read_bytes()
assert sha(dll)==equal['files'][0]['modified_sha256']=='fafbe96d4dffdfc7027599576cc0d093321c0ce392ef47f8d2a64c5baca2770e'
csv=OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv'
preserved={str(ROOT/'GameAssembly.dll'):sha(dll),str(csv):sha(csv.read_bytes())}
run=OUT/'late-experimental-death-knell-drops'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for rel,data in [(REL,source),(LOC,locale_source)]:
 p=run/'backup'/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
 assert sha(p.read_bytes())==sha(data)
class Generator(TypeTreeGenerator):
 def get_nodes(self,assembly,fullname):
  nodes=super().get_nodes(assembly.removesuffix('.dll'),fullname)
  for n in nodes:
   if n.m_Name=='m_Enabled' and n.m_Level==1:n.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(ROOT/REL))
target=next(o for o in env.objects if o.path_id==168 and o.assets_file.name=='level0');asset=target.assets_file
gen=Generator(asset.unity_version,generator='AssetStudio')
gen.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
 (ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator=gen
original=target.read_typetree();tree=copy.deepcopy(original)
before_raw={pid:o.get_raw_data() for pid,o in asset.objects.items()}
template=next(x for x in tree['unitReinforceDatas'] if x['id']==208194001)
assert template['unitID']==[4001] and template['extraUnitLevel']==9
assert template['activeRound']==8 and template['limitedScene']==[2,3]
assert template['supply']==350 and not template['isAsynBattle']
rounds=list(range(11,99,3));assert len(rounds)==30 and rounds[-1]==98
schedule=next(x for x in tree['unitReinforceRoundPool'] if x['id']==56)
assert schedule['limitedScene']==[2,3]
assert all(r in schedule['roundGroup'] and r<schedule['supplyRound'] for r in rounds)
all_ids={x['id'] for v in original.values() if isinstance(v,list) for x in v if isinstance(x,dict) and isinstance(x.get('id'),int)}
mapping=[];added=[]
for r in rounds:
 assert not any(x['activeRound']==r and 4001 in x['unitID'] and set(x['limitedScene'])&{2,3} for x in original['unitReinforceDatas'])
 new_id=701000000+r;assert new_id not in all_ids
 all_ids.add(new_id)
 row=copy.deepcopy(template);row['id']=new_id;row['activeRound']=r
 tree['unitReinforceDatas'].append(row);added.append(row)
 mapping.append(dict(round=r,id=new_id,source_id=template['id']))
assert len({x['id'] for x in tree['unitReinforceDatas']})==len(tree['unitReinforceDatas'])
for row in added:
 restored=copy.deepcopy(row);restored['id']=template['id'];restored['activeRound']=template['activeRound']
 assert restored==template
assert tree['unitReinforceDatas'][:-30]==original['unitReinforceDatas']
restored=copy.deepcopy(tree);restored['unitReinforceDatas']=original['unitReinforceDatas']
assert restored==original,'An unrelated config field changed'
# Check each requested round contains exactly the new package; retain all
# original packages, including normal Death Knell 2001 and officer unit 5203.
for r in rounds:
 for scene in [2,3]:
  choices=[x for x in tree['unitReinforceDatas'] if x['activeRound']==r and scene in x['limitedScene'] and 4001 in x['unitID']]
  assert len(choices)==1 and choices[0]['extraUnitLevel']==9 and choices[0]['unitID']==[4001]
target.save_typetree(tree)
stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
check_env=UnityPy.load(str(stage));check=next(o for o in check_env.objects if o.path_id==168 and o.assets_file.name=='level0')
assert set(check.assets_file.objects)==set(before_raw)
changed=[pid for pid,o in check.assets_file.objects.items() if o.get_raw_data()!=before_raw[pid]];assert changed==[168]
raw=check.get_raw_data();node=gen.get_nodes_up('GRCore','GameRiver.ConfigDataContainer')
decoded=read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check.assets_file)
assert decoded==tree,'Config serialization roundtrip failed'

# Preserve each language's existing text under the new IDs. The display code
# builds translation terms from the definition ID, so copying rows alone would
# leave the added cards without their source translations.
le=UnityPy.load(str(ROOT/LOC));le.typetree_generator=gen
lo=next(o for o in le.objects if o.path_id==2033 and o.assets_file.name=='resources.assets');la=lo.assets_file
locale_before_raw={pid:o.get_raw_data() for pid,o in la.objects.items()}
locale_original=lo.read_typetree();locale_node=lo._get_typetree_node();lt=copy.deepcopy(locale_original)
terms=lt['mSource']['mTerms'];by_term={x['Term']:x for x in terms}
assert len(by_term)==len(terms)
source_terms=[x for x in terms if x['Term'].startswith('ConfigData/UnitReinforceData/') and x['Term'].endswith('_208194001')]
assert {x['Term'].rsplit('/',1)[1].rsplit('_',1)[0] for x in source_terms}=={'name','description'}
new_terms=[]
for row in added:
 for st in source_terms:
  nt=copy.deepcopy(st);nt['Term']=st['Term'].removesuffix('_208194001')+'_'+str(row['id'])
  assert nt['Term'] not in by_term
  terms.append(nt);by_term[nt['Term']]=nt;new_terms.append(nt)
assert len(new_terms)==60
for index,nt in enumerate(new_terms):
 st=source_terms[index%2]
 assert {k:v for k,v in nt.items() if k!='Term'}=={k:v for k,v in st.items() if k!='Term'}
locale_restored=copy.deepcopy(lt);locale_restored['mSource']['mTerms']=locale_original['mSource']['mTerms']
assert locale_restored==locale_original
lo.save_typetree(lt)
locale_stage=run/'staged'/LOC;locale_stage.parent.mkdir(parents=True,exist_ok=True);locale_stage.write_bytes(la.save())
lcheck_env=UnityPy.load(str(locale_stage));lcheck_env.typetree_generator=gen
lcheck=next(o for o in lcheck_env.objects if o.path_id==2033 and o.assets_file.name=='resources.assets')
assert set(lcheck.assets_file.objects)==set(locale_before_raw)
locale_changed=[pid for pid,o in lcheck.assets_file.objects.items() if o.get_raw_data()!=locale_before_raw[pid]]
assert locale_changed==[2033]
locale_raw=lcheck.get_raw_data()
locale_decoded=read_typetree(locale_node,EndianBinaryReader(locale_raw,endian='<'),byte_size=len(locale_raw),assetsfile=lcheck.assets_file)
assert locale_decoded==lt,'Localization serialization roundtrip failed'
assert (ROOT/REL).read_bytes()==source and (ROOT/LOC).read_bytes()==locale_source
assert all(sha(Path(p).read_bytes())==h for p,h in preserved.items())
files=[]
for rel,before in [(REL,source),(LOC,locale_source)]:
 files.append(dict(relative_path=rel,source=str(ROOT/rel),backup=str(run/'backup'/rel),staged=str(run/'staged'/rel),original_sha256=sha(before),modified_sha256=sha((run/'staged'/rel).read_bytes())))
m=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
 scope='Survival solo and co-op, all difficulties',files=files,preserved_files=preserved,
 source_package=template,added_rounds=rounds,added_packages=mapping,added_definitions=len(added),added_translation_terms=len(new_terms),
 validation=dict(all_thirty_requested_rounds_checked=True,both_survival_scenes_checked=True,
  unique_new_ids=True,only_id_and_activeRound_differ_from_template=True,
  all_original_definitions_and_other_config_preserved=True,round_schedule_unchanged=True,
  unit_id_4001_only=True,equal_odds_picker_dll_byte_identical=True,
  config_serialization_roundtrip_equal=True,localization_serialization_roundtrip_equal=True,
  config_changed_asset_objects=changed,localization_changed_asset_objects=locale_changed,
  all_original_localization_terms_preserved=True,all_source_languages_copied=True),
 behavior='Add a distinct copy of package 208194001 (one level-9 Experimental Death Knell, unit 4001, cost 350) for each unit-drop round 11 through 98. All source package properties including its repeatability flag are preserved. The existing equal-type first-slot picker recognizes the added packages through its unchanged eligibility rules.')
for path in [run/'manifest.json',OUT/'latest-late-experimental-death-knell-drops.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
(run/'unit-pool-fixture.json').write_text(json.dumps(tree['unitReinforceDatas']),encoding='utf8')
(run/'README.md').write_text('''# Late Experimental Death Knell unit drops

Survival solo and co-op, all difficulties: add one level-9 Experimental Death Knell (unit ID 4001) package costing 350 supplies at rounds 11, 14, 17, then every three rounds through 98. Thirty new definitions copy the existing round-8 package 208194001. Each copy has a new ID and its own activeRound; all other fields match the source, including canRepeated=false. Each round has a separate card definition, so selecting a prior round's card does not consume a later round's card.

The round-2, round-5 and round-8 packages remain intact. Normal Death Knell unit 2001 and the Expedition officer version 5203 are unchanged. No additional 4001 packages are added to non-Survival modes.

GameAssembly.dll is byte-identical to the installed equal-type picker build. The first slot therefore gives eligible fielded unit types equal odds, then chooses one of that type's eligible packages. The other three slots, normal fallback, existing edited pools, Equipment Expansion guarantee and all previous mods are preserved. Adding these entries also allows the stock other-slot rules to offer this package where those rules permit it.

Changed files: Mechabellum_Data/level0 (only config object 168, thirty appended definitions) and Mechabellum_Data/resources.assets (only localization object 2033, sixty appended translation terms copied for every existing language). No existing configuration or translation row is altered. The edited CSV is unchanged and does not contain unit drops.

Validation checks every requested round in both Survival scene codes, unique IDs, exact source-package equivalence except ID/round, preservation of all old data, Unity serialization roundtrips, and byte-identical DLL/CSV. Actual gameplay has not been tested. Restart the game and begin a new Survival run so its cached unit-drop pool includes the additions.

To undo only this change, close the game and restore both files under backup/Mechabellum_Data into the game's Mechabellum_Data directory. Keep GameAssembly.dll as it is to retain the equal-type picker and all earlier native mods.
''',encoding='utf8')
print(json.dumps(dict(run=str(run),added_packages=len(added),rounds=rounds,files=files,validation=m['validation']),indent=2))
