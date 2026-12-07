"""Merge Rhino AA with all explicit friendly-fire flags disabled, then install on request."""
from pathlib import Path
from datetime import datetime,timezone
import json,sys,hashlib,copy,subprocess,shutil
P=Path(__file__).resolve().parent;G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0';pointer=P/'latest-no-friendly-fire-flags.json';rhino_pointer=P/'latest-rhino-sandworm-antiair.json'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
if '--install' in sys.argv:
 m=json.loads(pointer.read_text());R=Path(m['run']);assert not m['installed'] and m['validation']['passed']
 assert len(m['changes'])==9 and m['validation']['changed_asset_objects']==[168,182,193]
 assert m['rhino_antiair']['technology_id']==3123
 for f in m['files']:
  assert sha(f['source'])==f['original_sha256'] and sha(f['backup'])==f['original_sha256'] and sha(f['staged'])==f['modified_sha256']
 assert all(sha(p)==h for p,h in m['preserved_files'].items())
 check=subprocess.run(['powershell','-NoProfile','-Command','if (Get-Process -Name Mechabellum -ErrorAction SilentlyContinue) { exit 2 }'],capture_output=True)
 assert check.returncode==0,'Close Mechabellum before installation'
 copied=[]
 try:
  for f in m['files']:
   assert sha(f['source'])==f['original_sha256'];copied.append(f);shutil.copyfile(f['staged'],f['source']);assert sha(f['source'])==f['modified_sha256']
  assert all(sha(p)==h for p,h in m['preserved_files'].items())
 except BaseException:
  for f in reversed(copied):shutil.copyfile(f['backup'],f['source'])
  raise
 m.update(installed=True,installed_utc=datetime.now(timezone.utc).isoformat(),post_install_hashes_verified=True)
 for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
 rhino=json.loads(rhino_pointer.read_text());rhino.update(installation_deferred_by_user=False,
  installation_status='Superseded: Rhino anti-air is included in the installed combined friendly-fire patch.',
  superseded_by=str(R/'manifest.json'),included_in_installed_patch=True)
 for p in [rhino_pointer,Path(rhino['run'])/'manifest.json']:p.write_text(json.dumps(rhino,indent=2),encoding='utf8')
 print(json.dumps(dict(installed=True,friendly_fire_flags_disabled=9,rhino_antiair_3123=True,backups_verified=True,other_mods_preserved=True,run=str(R),in_game_tested=False),indent=2));sys.exit()

sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
rhino=json.loads(rhino_pointer.read_text());assert not rhino['installed'] and rhino['validation']['passed']
inspection=json.loads((P/'friendly-fire-inspection.json').read_text());hashes=inspection['source_hashes']
assert all(sha(p)==h for p,h in hashes.items())
rf=rhino['files'][0];assert sha(rf['staged'])==rf['modified_sha256'] and sha(rf['backup'])==rf['original_sha256']==hashes[str(G/REL)]
v=json.loads((P/'latest-version-port.json').read_text())
R=P/'no-friendly-fire-flags'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');backup=R/'backup'/REL;backup.parent.mkdir(parents=True)
backup.write_bytes((G/REL).read_bytes());assert sha(backup)==hashes[str(G/REL)]
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(rf['staged']);a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
live=UnityPy.load(str(G/REL));live_asset=next(iter(live.files.values()));live_raw={pid:x.get_raw_data() for pid,x in live_asset.objects.items()}
assert set(a.objects)==set(live_raw) and [pid for pid,x in a.objects.items() if x.get_raw_data()!=live_raw[pid]]==[168]
trees={pid:a.objects[pid].read_typetree() for pid in [168,182,193]};before=copy.deepcopy(trees)
restored_rhino=copy.deepcopy(trees[168]);row=next(x for x in restored_rhino['cardDatas'] if x['id']==5)
for k,old in rhino['before'].items():assert row[k]==rhino['after'][k];row[k]=old
assert restored_rhino==inspection['config']['168']
assert trees[182]==inspection['config']['182'] and trees[193]==inspection['config']['193']
targets={(182,'explosionSkillDatas','enableFriendlyFire'):{1002001,5102001,20002,5020002},
 (193,'deadExplosiveTechnologyDatas','enableFriendlyFire'):{2805,28055,285005},
 (193,'killExplosionTechDatas','canHitAlly'):{5322,535022}}
changes=[]
for (pid,table,field),ids in targets.items():
 rows=[x for x in trees[pid][table] if x['id'] in ids];assert {x['id'] for x in rows}==ids
 for row in rows:
  assert row[field] is True;row[field]=False;changes.append(dict(object_id=pid,table=table,id=row['id'],name=row['name'],field=field,before=True,after=False))
assert len(changes)==9
for pid in [182,193]:
 restored=copy.deepcopy(trees[pid])
 for ch in changes:
  if ch['object_id']==pid:next(x for x in restored[ch['table']] if x['id']==ch['id'])[ch['field']]=True
 assert restored==before[pid]
assert trees[168]==before[168]
for tree in trees.values():
 for rows in tree.values():
  if not isinstance(rows,list):continue
  for row in rows:
   if isinstance(row,dict):assert not row.get('enableFriendlyFire',False) and not row.get('canHitAlly',False)
nodes={pid:a.objects[pid]._get_typetree_node() for pid in [182,193]}
for pid in [182,193]:a.objects[pid].save_typetree(trees[pid])
stage=R/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(live_raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=live_raw[pid]];assert changed==[168,182,193]
assert ca.objects[168].get_raw_data()==a.objects[168].get_raw_data()
for pid in [182,193]:
 b=ca.objects[pid].get_raw_data();assert read_typetree(nodes[pid],EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==trees[pid]
assert all(sha(p)==h for p,h in hashes.items())
validation=dict(passed=True,explicit_friendly_fire_flags_disabled=9,changed_asset_objects=changed,
 rhino_tech_3123_preserved=True,only_nine_flags_changed_beyond_rhino=True,serialization_roundtrip_equal=True,
 all_other_configuration_preserved=True,fire_acid_and_commander_targeting_unchanged=True,
 previous_11_antiair_additions_and_emp_nerf_preserved=True,backup_verified=True,live_game_unchanged=True,in_game_tested=False)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,scope='All nine explicit friendly-fire tags; Rhino Sandworm anti-air addition',
 changes=changes,rhino_antiair=dict(unit_id=5,technology_id=3123,supply=100,damage_bonus_percent=30,staged_manifest=str(Path(rhino['run'])/'manifest.json')),
 validation=validation,previous_manifest=inspection['previous_manifest'],
 preserved_files={p:h for p,h in hashes.items() if p!=str(G/REL)},
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))])
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
(R/'README.txt').write_text('Explicit friendly-fire tags disabled + Rhino Sandworm anti-air\n\n'
 'Nine flags disabled: Spider Mines explosions 1002001/5102001; Fire Badger Scorching Charge explosions 20002/5020002; Rhino Final Blitz 2805/28055/285005; Typhoon Wreckage Detonation 5322/535022. Includes all existing alternate definitions. No explosion damage, radius, activation or suicide mechanic is changed.\n'
 'Rhino (standard card 5) has existing Sandworm tech 3123 appended to available and default technologies: 100 supplies, anti-air and +30% main attack damage, definition unchanged. All nine existing Rhino technologies remain.\n'
 'This is the explicit-tag change requested after reviewing the broader friendly-fire scope. Fire (including Scorching Charge lingering ground fire), acid, commander strikes, smoke, oil and their targeting remain unchanged. No global friendly-fire hook is added.\n'
 'All previously installed mods remain, including the eleven tech-3115 additions, EMP technology-shutdown nerf, native reroll bonuses and reinforcement translations. Only level0 objects 168/182/193 changed; DLL/resources/metadata/CSV are unchanged.\n'
 'Backup: backup/Mechabellum_Data/level0 is the immediately preceding installed modded file. Close the game and restore that file to undo both additions in this combined patch.\n'
 'Validation: manifest.json and validation.json. Actual gameplay has not been tested. Restart Mechabellum and use a new offline match to test the changes.\n',encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),validation=validation),indent=2))
