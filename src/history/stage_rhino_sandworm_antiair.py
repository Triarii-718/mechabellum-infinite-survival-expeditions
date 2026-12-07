"""Stage Sandworm's existing anti-air technology on standard Rhino only."""
from pathlib import Path
from datetime import datetime,timezone
import json,sys,hashlib,copy
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum');REL='Mechabellum_Data/level0'
v=json.loads((P/'latest-version-port.json').read_text());inspection=json.loads((P/'friendly-fire-inspection.json').read_text())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
hashes=inspection['source_hashes'];assert all(sha(p)==h for p,h in hashes.items())
R=P/'rhino-sandworm-antiair'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=R/'backup'/REL;backup.parent.mkdir(parents=True);backup.write_bytes((G/REL).read_bytes());assert sha(backup)==hashes[str(G/REL)]
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(G/REL));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[168];node=o._get_typetree_node();before=o.read_typetree();assert before==inspection['config']['168'];after=copy.deepcopy(before)
tech=a.objects[193].read_typetree();aa=next(x for x in tech['airAttackTechnologyDatas'] if x['id']==3123)
assert aa['targetSkillID']==0 and aa['mainSkillEffect'] and not aa['extraSkillEffect'] and aa['supply']==100
assert aa['damageChangeRate']==[{'m_rawValue':1288490188}]
worm=next(x for x in before['cardDatas'] if x['id']==23);assert 3123 in worm['technologies']
rhino=next(x for x in after['cardDatas'] if x['id']==5);old={k:rhino[k].copy() for k in ['technologies','defaultTechnologies']}
for k in old:assert 3123 not in rhino[k];rhino[k].append(3123)
restored=copy.deepcopy(after);row=next(x for x in restored['cardDatas'] if x['id']==5)
for k,val in old.items():row[k]=val
assert restored==before
raw={pid:x.get_raw_data() for pid,x in a.objects.items()};o.save_typetree(after)
stage=R/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[168]
b=ca.objects[168].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
assert all(sha(p)==h for p,h in hashes.items())
validation=dict(passed=True,only_two_rhino_lists_changed=True,changed_asset_objects=changed,
 tech_3123_and_weapon_definitions_unchanged=True,serialization_roundtrip_equal=True,
 all_other_mods_preserved=True,live_game_unchanged=True,backup_verified=True,in_game_tested=False)
m=dict(run=str(R),installed=False,in_game_tested=False,installation_deferred_by_user=True,
 installation_status='Staged only; user requested keeping pending changes staged while playing',
 unit_id=5,unit_name='Rhino',technology_id=3123,technology_source_unit='Sandworm',supply=100,damage_bonus_percent=30,
 before=old,after={k:rhino[k].copy() for k in old},validation=validation,
 preserved_files={p:h for p,h in hashes.items() if p!=str(G/REL)},previous_manifest=inspection['previous_manifest'],
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))])
for p in [R/'manifest.json',P/'latest-rhino-sandworm-antiair.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
(R/'README.txt').write_text('STAGED ONLY: Rhino with Sandworm anti-air tech 3123\n\n'
 'Append existing tech 3123 to technologies and defaultTechnologies on standard Rhino (card/mech ID 5). Existing 100-supply cost, anti-air effect and +30% attack damage are reused unchanged. Standard Sandworm and alternate mode definitions are unchanged. Rhino now has 10 available/default technologies. Actual melee attack behavior against aircraft requires in-game verification.\n'
 'Only level0 config object 168 and two Rhino lists changed. No friendly-fire changes are included in this file; that broader work is still under discussion. All prior mods, including tech 3115 additions, EMP nerf and late reinforcement translations, remain.\n'
 'Do not install while the game is running. The user requested keeping pending changes staged; wait for their explicit readiness before installation. If combined with a later friendly-fire patch, apply that patch to this staged file or merge the changes before copying; do not overwrite one staged feature with another.\n'
 'Backup: backup/Mechabellum_Data/level0 is the immediately preceding installed modded file.\n',encoding='utf8')
print(json.dumps(dict(staged=True,installed=False,run=str(R),technology_id=3123,rhino_technology_count=len(rhino['technologies']),validation=validation),indent=2))
