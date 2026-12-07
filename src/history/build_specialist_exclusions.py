"""Disable the requested officer choices through ReinforceItemScope.None."""
from pathlib import Path
from datetime import datetime,timezone
import copy,hashlib,json,sys,shutil,subprocess
P=Path(__file__).resolve().parent
sys.path.insert(0,str(P/'python-libs'))
G=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0'
POINTER=P/'latest-specialist-exclusions.json'
TARGETS={20029:'Marksman Specialist',20033:'Rhino Specialist',20034:'Cost Control Specialist',
 20036:'Sabertooth Specialist',20037:'Farseer Specialist',20038:'Fire Badger Specialist',20039:'Typhoon Specialist'}
ELITE_MISSILE='--elite-on-missile-off' in sys.argv
if ELITE_MISSILE:TARGETS[10011]='Missile Specialist'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(m):
 for p in [Path(m['run'])/'manifest.json',POINTER]:p.write_text(json.dumps(m,indent=2),encoding='utf8')
if '--install' in sys.argv:
 m=json.loads(POINTER.read_text());assert not m['installed']
 f=m['files'][0]
 assert sha(f['source'])==f['original_sha256'],'Live level0 changed since staging'
 assert sha(f['backup'])==f['original_sha256'] and sha(f['staged'])==f['modified_sha256']
 for p,h in m['preserved_files'].items():assert sha(p)==h,('Preserved file changed',p)
 check=subprocess.run(['powershell','-NoProfile','-Command',"if (Get-Process -Name Mechabellum -ErrorAction SilentlyContinue) { exit 2 }"],capture_output=True)
 assert check.returncode==0,'Mechabellum must be closed before installing'
 try:
  shutil.copyfile(f['staged'],f['source']);assert sha(f['source'])==f['modified_sha256']
  for p,h in m['preserved_files'].items():assert sha(p)==h
 except BaseException:
  shutil.copyfile(f['backup'],f['source']);raise
 m.update(installed=True,installed_utc=datetime.now(timezone.utc).isoformat());save(m)
 print(json.dumps(dict(installed=True,run=m['run'],disabled=list(TARGETS.values()),changes=len(m['changes']),other_mods_preserved=True),indent=2));sys.exit()
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
v=json.loads((P/'latest-version-port.json').read_text());assert v['installed']
previous=json.loads(POINTER.read_text()) if ELITE_MISSILE else None
if previous:assert previous['installed']
for f in v['files']:
 expected=previous['files'][0]['modified_sha256'] if previous and f['relative_path']==REL else f.get('modified_sha256',f['original_sha256'])
 assert sha(f['source'])==expected,('Current game differs from installed mods',f['source'])
r=P/'specialist-exclusions'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=r/'backup'/REL;backup.parent.mkdir(parents=True);shutil.copyfile(G/REL,backup)
preserved={str(G/x):sha(G/x) for x in ['GameAssembly.dll','Mechabellum_Data/resources.assets','Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat']}
csv=P.parent/'Mechabellum-Reinforcement-Items-Updated.csv';preserved[str(csv)]=sha(csv)
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(G/REL));asset=next(x.assets_file for x in env.objects if x.assets_file.name=='level0')
gen=Gen(asset.unity_version,generator='AssetStudio')
gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());env.typetree_generator=gen
raw={pid:o.get_raw_data() for pid,o in asset.objects.items()}
obj=asset.objects[168];node=obj._get_typetree_node();original=obj.read_typetree()
snapshot=Path(previous['run'])/'config-after.json' if previous else Path(v['run'])/'merged-config.json'
assert original==json.loads(snapshot.read_text(encoding='utf8'))
modified=copy.deepcopy(original);rows={x['id']:x for x in modified['officerDatas']};changes=[]
for ident,name in TARGETS.items():
 row=rows[ident];assert row['scope'] in [0,1,2,3]
 if ident not in [20034,10011]:assert len(row['unitID'])==1
 if row['scope']!=0:changes.append(dict(table='officerDatas',id=ident,name=name,field='scope',before=row['scope'],after=0))
 row['scope']=0
if ELITE_MISSILE:
 elite=rows[20032];assert elite['scope']==2 and elite['limitedScene']==[0,1,4,6,7]
 changes.append(dict(table='officerDatas',id=20032,name='Elite Specialist',field='limitedScene',before=elite['limitedScene'].copy(),after=[0,1,2,3,4,6,7]))
 elite['limitedScene']=[0,1,2,3,4,6,7]
 assert len(changes)==2 and rows[10011]['scope']==0
else:assert len(changes)==6 and rows[20037]['scope']==0 # Farseer was already disabled.
obj.save_typetree(modified)
stage=r/'staged'/REL;stage.parent.mkdir(parents=True);stage.write_bytes(asset.save())
ce=UnityPy.load(str(stage));ca=next(iter(ce.files.values()))
assert set(ca.objects)==set(raw)
assert [pid for pid,o in ca.objects.items() if o.get_raw_data()!=raw[pid]]==[168]
data=ca.objects[168].get_raw_data();after=read_typetree(node,EndianBinaryReader(data,endian='<'),byte_size=len(data),assetsfile=ca)
assert after==modified
restored=copy.deepcopy(after)
for change in changes:next(x for x in restored['officerDatas'] if x['id']==change['id'])[change['field']]=change['before']
assert restored==original,'Unrelated configuration changed'
assert sha(backup)==sha(G/REL)
for p,h in preserved.items():assert sha(p)==h
m=dict(run=str(r),game_path=str(G),installed=False,in_game_tested=False,steam_build=v['steam_build'],
 files=[dict(relative_path=REL,source=str(G/REL),backup=str(backup),staged=str(stage),original_sha256=sha(backup),modified_sha256=sha(stage))],
 preserved_files=preserved,disabled_officers=TARGETS,changes=changes,already_disabled=[dict(id=20037,name=TARGETS[20037])],
 behavior='Scope None (0): excluded from opening officer choices and mid-match reinforcements across offline modes.',
 validation=dict(serialization_roundtrip_equal=True,only_requested_officer_fields_changed=True,all_other_objects_byte_identical=True,all_other_mods_preserved=True),
 previous_install_manifest=str(Path(previous['run'])/'manifest.json') if previous else str(P/'latest-version-port.json'),csv_unchanged=True,
 enabled_for_survival=[dict(id=20032,name='Elite Specialist',scope='Opening only')] if ELITE_MISSILE else [])
save(m)
(r/'config-after.json').write_text(json.dumps(after),encoding='utf8')
(r/'README.txt').write_text('Specialist exclusions\n\nDisabled for opening officer choices and mid-match reinforcements: '+', '.join(TARGETS.values())+'.\n'+
 ('Elite Specialist enabled for Survival solo/co-op opening choices; Missile Specialist scope set to None (0). Only those two fields changed in this installation.\n' if ELITE_MISSILE else 'Only six OfficerData.scope fields changed to None (0). Farseer Specialist was already None.\n')+
 'Definitions remain present for references and existing saves.\n'
 'Only Mechabellum_Data/level0 is installed. All other objects and configuration fields are preserved, including prior mods and the Survival budget cycle.\n'
 'The edited reinforcement CSV is unchanged; these exclusions are recorded separately in manifest.json. Importing an older CSV can overwrite its Scope values.\n'
 'Backup: backup/Mechabellum_Data/level0 is the modded file immediately before this change. Restore it with the game closed to undo only these exclusions.\n'
 'Verified by asset roundtrip and exact field comparison. In-game testing remains for the user.\n',encoding='utf8')
print(json.dumps(dict(staged=True,run=str(r),changes=changes,already_disabled=m['already_disabled'],validation=m['validation']),indent=2))
