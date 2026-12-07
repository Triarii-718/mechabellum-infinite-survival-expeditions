"""Audit all BuffData technology-shutdown flags and clear remaining ones."""
from pathlib import Path
from datetime import datetime,timezone
import json,sys,hashlib,copy,subprocess,shutil
P=Path(__file__).resolve().parent;pointer=P/'latest-no-technology-shutdown.json'
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum');REL='Mechabellum_Data/level0'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
if '--install' in sys.argv:
 m=json.loads(pointer.read_text());R=Path(m['run']);assert not m['installed'] and m['validation']['passed']
 assert not m.get('installation_deferred_by_user') or '--user-ready' in sys.argv,'User requested keeping this fix staged; wait for explicit readiness before installation.'
 assert m['validation']['remaining_enabled_flags']==0 and m['validation']['changed_asset_objects']==[168]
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
 m.update(installed=True,installed_utc=datetime.now(timezone.utc).isoformat(),post_install_hashes_verified=True,installation_deferred_by_user=False,installation_status='Installed after explicit user readiness')
 for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
 print(json.dumps(dict(installed=True,changed_buff_ids=[x['id'] for x in m['changes']],remaining_enabled_flags=0,backups_verified=True,other_mods_preserved=True,run=str(R),in_game_tested=False),indent=2));sys.exit()

sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
prev=json.loads((P/'latest-no-friendly-fire-flags.json').read_text());assert prev['installed']
hashes={f['source']:f['modified_sha256'] for f in prev['files']};hashes.update(prev['preserved_files']);assert all(sha(p)==h for p,h in hashes.items())
v=json.loads((P/'latest-version-port.json').read_text());mi=json.loads(Path(v['active_metadata_index']).read_text())
owners=[]
for t in mi['types']:
 if t['fieldStart']<0:continue
 if any(f['name']=='disableTechnology' for f in mi['fields'][t['fieldStart']:t['fieldStart']+t['fieldCount']]):owners.append(t['namespace']+'.'+t['name'])
assert owners==['GameRiver.BuffData'],owners
R=P/'no-technology-shutdown'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');backup=R/'backup'/REL;backup.parent.mkdir(parents=True)
backup.write_bytes((G/REL).read_bytes());assert sha(backup)==hashes[str(G/REL)]
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
e=UnityPy.load(str(G/REL));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[168];node=o._get_typetree_node();before=o.read_typetree();after=copy.deepcopy(before)
all_buffs=before['buffDatas'];enabled=[x for x in all_buffs if x['disableTechnology']];assert len(enabled)==1 and enabled[0]['id']==20064
changes=[]
for row in after['buffDatas']:
 if row['disableTechnology']:
  row['disableTechnology']=False;changes.append(dict(id=row['id'],name=row['name'],field='disableTechnology',before=True,after=False))
assert not any(x['disableTechnology'] for x in after['buffDatas'])
restored=copy.deepcopy(after)
for ch in changes:next(x for x in restored['buffDatas'] if x['id']==ch['id'])['disableTechnology']=True
assert restored==before,'An unrelated field changed'
techs=a.objects[193].read_typetree();sources=[];ids={x['id'] for x in enabled}
for table,rows in techs.items():
 if isinstance(rows,list):
  for row in rows:
   if isinstance(row,dict) and row.get('buffID') in ids:
    sources.append(dict(table=table,technology_id=row['id'],buff_id=row['buffID'],name=row['name'],unit_card_ids=[x['id'] for x in before['cardDatas'] if row['id'] in x['technologies']]))
assert {x['technology_id'] for x in sources}=={180468,1804168}
raw={pid:x.get_raw_data() for pid,x in a.objects.items()};o.save_typetree(after)
stage=R/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(a.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[168]
b=ca.objects[168].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
assert all(sha(p)==h for p,h in hashes.items())
validation=dict(passed=True,tag_declaring_types=owners,buff_definitions_checked=len(all_buffs),flags_changed=len(changes),remaining_enabled_flags=0,
 changed_asset_objects=changed,only_disableTechnology_changed=True,all_other_configuration_preserved=True,
 serialization_roundtrip_equal=True,backup_verified=True,other_files_unchanged=True,in_game_tested=False)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,changes=changes,technology_sources=sources,
 validation=validation,previous_manifest=str(Path(prev['run'])/'manifest.json'),
 preserved_files={p:h for p,h in hashes.items() if p!=str(G/REL)},
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))])
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
(R/'README.txt').write_text('All disableTechnology status flags off\n\n'
 f'Audited {len(all_buffs)} installed BuffData records and metadata declarations of the exact disableTechnology field. Only BuffData declares this field. Earlier EMP patch already disabled 35 records; only Super Degeneration Beam buff 20064 remained. It is shared by technologies 180468/1804168, used by Experimental Wraith unit definitions 68/168.\n'
 'Set only buff 20064 disableTechnology to false. Preserve its two-second duration, refresh schedule, -40% movement speed, -30% attack damage and +30% damage received. All BuffData disableTechnology fields are now false. Existing tooltip text is unchanged.\n'
 'Only level0 config object 168 changes. All other fields, objects, files and prior mods remain, including Rhino Sandworm anti-air 3123, eleven Arclight anti-air additions, nine friendly-fire flag changes and earlier EMP changes.\n'
 'Backup: backup/Mechabellum_Data/level0 is the immediately preceding installed modded file. Close the game and restore that file to undo only this change. Restart the game and test a new offline match. Actual gameplay has not been tested.\n',encoding='utf8')
print(json.dumps(dict(staged=True,installed=False,run=str(R),sources=sources,validation=validation),indent=2))
