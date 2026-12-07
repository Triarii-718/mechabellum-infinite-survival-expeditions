"""Remove the technology-disable flag from EMP buffs; preserve all other mods."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,copy,subprocess,shutil
P=Path(__file__).resolve().parent;pointer=P/'latest-emp-no-technology-shutdown.json'
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum');REL='Mechabellum_Data/level0'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
if '--install' in sys.argv:
 m=json.loads(pointer.read_text());R=Path(m['run']);assert not m['installed'] and m['validation']['passed']
 assert len(m['changes'])==35 and m['validation']['changed_asset_objects']==[168]
 for f in m['files']:
  assert sha(f['source'])==f['original_sha256'] and sha(f['backup'])==f['original_sha256'] and sha(f['staged'])==f['modified_sha256']
 assert all(sha(p)==h for p,h in m['preserved_files'].items())
 check=subprocess.run(['powershell','-NoProfile','-Command','if (Get-Process -Name Mechabellum -ErrorAction SilentlyContinue) { exit 2 }'],capture_output=True)
 assert check.returncode==0,'Close Mechabellum before installing'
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
 print(json.dumps(dict(installed=True,emp_definitions_changed=len(m['changes']),backups_verified=True,other_mods_preserved=True,run=str(R),in_game_tested=False),indent=2));sys.exit()

sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
inspection=json.loads((P/'emp-status-inspection.json').read_text());hashes=inspection['source_hashes']
assert all(sha(p)==h for p,h in hashes.items()),'Game files changed since inspection'
previous=json.loads((P/'latest-shared-antiair-tech.json').read_text());assert previous['installed']
v=json.loads((P/'latest-version-port.json').read_text())
source=(G/REL).read_bytes();source_hash=sha(G/REL)
preserved={p:h for p,h in hashes.items() if p!=str(G/REL)}
R=P/'emp-no-technology-shutdown'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=R/'backup'/REL;backup.parent.mkdir(parents=True);backup.write_bytes(source);assert sha(backup)==source_hash
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(G/REL));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[168];node=o._get_typetree_node();before=o.read_typetree();after=copy.deepcopy(before)
targets={x['id']:x for x in inspection['buff_definitions'] if x['effectType']==1}
assert len(targets)==35 and 20064 not in targets
changes=[]
for row in after['buffDatas']:
 if row['id'] not in targets:continue
 assert row==targets[row['id']] and row['disableTechnology'] and row['debuff']
 row['disableTechnology']=False;changes.append(dict(id=row['id'],name=row['name'],field='disableTechnology',before=True,after=False))
assert len(changes)==35
assert not any(x['effectType']==1 and x['disableTechnology'] for x in after['buffDatas'])
restored=copy.deepcopy(after)
for row in restored['buffDatas']:
 if row['id'] in targets:row['disableTechnology']=True
assert restored==before,'An unrelated field changed'
assert next(x for x in after['buffDatas'] if x['id']==20064)==next(x for x in before['buffDatas'] if x['id']==20064)
raw={pid:x.get_raw_data() for pid,x in a.objects.items()};o.save_typetree(after)
stage=R/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[168]
b=ca.objects[168].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
assert all(sha(p)==h for p,h in hashes.items())
validation=dict(passed=True,emp_definitions_changed=35,changed_asset_objects=changed,serialization_roundtrip_equal=True,
 only_disableTechnology_changed=True,slowdown_duration_and_other_buff_fields_preserved=True,
 unrelated_technology_shutdown_buff_20064_preserved=True,all_other_configuration_preserved=True,
 backup_verified=True,other_game_files_and_csv_unchanged=True,in_game_tested=False)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,changes=changes,validation=validation,
 scope='EMP status definitions, including unit, equipment, commander, experimental and asynchronous variants',
 previous_manifest=str(Path(previous['run'])/'manifest.json'),preserved_files=preserved,
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=source_hash,modified_sha256=sha(stage))])
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
(R/'README.txt').write_text('EMP without technology shutdown\n\n'
 'Changed disableTechnology from true to false on 35 EMP status definitions (effectType 1), including ordinary unit techs, equipment, commander skills, experimental and asynchronous variants. All original slowdown strengths, durations, refresh behavior, visuals and other fields remain unchanged.\n'
 'The unrelated Super Degeneration Beam status 20064 (effectType 3) retains its technology-disable effect. Existing tooltip/localization text is not rewritten by this mechanics-only change.\n'
 'Only Mechabellum_Data/level0 object 168 changed. Every other configuration field/object and other game files are preserved, including the eleven tech-3115 additions and all previous mods.\n'
 'Backup: backup/Mechabellum_Data/level0 is the immediately preceding modded file. Close the game and restore it to the game Mechabellum_Data/level0 to undo only this change. Other mod files do not need restoring.\n'
 'Validation: validation.json and manifest.json. Restart the game and test in a new offline match; actual gameplay was not tested.\n',encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),validation=validation),indent=2))
