"""Stage the existing AA tech on eleven standard units, preserving other mods."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,copy
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
inspection=json.loads((P/'cross-unit-antiair-inspection.json').read_text())
previous=json.loads((P/'latest-native-reroll-bonuses.json').read_text());assert previous['installed']
for f in previous['files']:assert sha(f['source'])==f['modified_sha256'],f['relative_path']
assert all(sha(p)==h for p,h in inspection['game_hashes'].items())
v=json.loads((P/'latest-version-port.json').read_text())
preserved={p:h for p,h in inspection['game_hashes'].items() if p!=str(G/REL)}
preserved.update(previous['preserved_files'])
assert all(sha(p)==h for p,h in preserved.items())
source=(G/REL).read_bytes();source_hash=hashlib.sha256(source).hexdigest()
R=P/'shared-antiair-tech'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=R/'backup'/REL;backup.parent.mkdir(parents=True);backup.write_bytes(source);assert sha(backup)==source_hash
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(G/REL));a=next(iter(e.files.values()))
e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[168];node=o._get_typetree_node();before=o.read_typetree();assert before==inspection['config']['168']
techs=a.objects[193].read_typetree();assert techs==inspection['config']['193']
aa=next(x for x in techs['airAttackTechnologyDatas'] if x['id']==3115)
assert aa['targetSkillID']==0 and aa['mainSkillEffect'] and not aa['extraSkillEffect'] and aa['supply']==300
after=copy.deepcopy(before)
units={28:'Hound',31:'Vortex',13:'Sledgehammer',8:'Steel Ball',20:'Fire Badger',12:'Stormcaller',14:'Hacker',19:'Scorpion',3:'Vulcan',17:'War Factory',1:'Fortress'}
changes=[]
for ident,name in units.items():
 row=next(x for x in after['cardDatas'] if x['id']==ident)
 assert inspection['translations'][f'ConfigData/CardData/name_{ident}']==name
 assert row['mechID']==ident and set(row['technologies'])==set(row['defaultTechnologies'])
 old={k:row[k].copy() for k in ['technologies','defaultTechnologies']}
 for key in old:
  assert 3115 not in row[key] and len(row[key])==len(set(row[key]))
  row[key].append(3115)
 changes.append(dict(id=ident,name=name,before=old,after={k:row[k].copy() for k in old}))
assert len(changes)==11
restored=copy.deepcopy(after)
for ch in changes:
 row=next(x for x in restored['cardDatas'] if x['id']==ch['id'])
 for key,old in ch['before'].items():row[key]=old
assert restored==before,'Unrelated config changed'
raw={pid:x.get_raw_data() for pid,x in a.objects.items()}
o.save_typetree(after);stage=R/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[168]
b=ca.objects[168].get_raw_data();decoded=read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca);assert decoded==after
assert ca.objects[193].get_raw_data()==raw[193] and ca.objects[182].get_raw_data()==raw[182]
assert sha(G/REL)==source_hash and all(sha(p)==h for p,h in preserved.items())
validation=dict(passed=True,changed_unit_definitions=11,changed_fields=22,only_config_lists_changed=True,
 changed_asset_objects=changed,serialization_roundtrip_equal=True,original_tech_3115_unchanged=True,
 skill_definitions_unchanged=True,all_other_configuration_preserved=True,other_game_files_and_csv_unchanged=True,
 backup_verified=True,in_game_tested=False)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,technology_id=3115,
 scope='The eleven requested standard unit definitions; existing mode eligibility unchanged',
 previous_manifest=str(Path(previous['run'])/'manifest.json'),changes=changes,validation=validation,preserved_files=preserved,
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=source_hash,modified_sha256=sha(stage))])
for p in [R/'manifest.json',P/'latest-shared-antiair-tech.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
(R/'README.txt').write_text('Shared Anti-Aircraft Ammunition (tech 3115)\n\n'
 'Added existing tech 3115 to technologies and defaultTechnologies on Hound, Vortex, Sledgehammer, Steel Ball, Fire Badger, Stormcaller, Hacker, Scorpion, Vulcan, War Factory and Fortress. Standard unit IDs only; alternate Expedition definitions remain unchanged.\n'
 'The existing tech definition is reused unchanged: 300 supplies, main weapon effect, no additional range adjustment. All preexisting technologies remain selected by default. Activation and actual weapon behavior require in-game verification, especially special attacks and War Factory multiple weapons.\n'
 'Only Mechabellum_Data/level0 config object 168 changes: exactly two lists per requested unit. All other objects, native DLL, resources/assets translations, metadata and edited reinforcement CSV are preserved. Includes all previously installed mods.\n'
 'Backup is backup/Mechabellum_Data/level0, containing the immediately preceding modded file. With the game closed, restore this file to the game Mechabellum_Data/level0 to undo only this change. Do not restore older backups for this purpose.\n'
 'Restart the game and test in a new offline match. No game launch or gameplay testing was performed.\n',encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),checks=validation,units=[dict(name=x['name'],technology_count=len(x['after']['technologies'])) for x in changes]),indent=2))
