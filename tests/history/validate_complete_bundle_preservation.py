from pathlib import Path
import json,sys,copy,hashlib,struct
P=Path.cwd();sys.path.insert(0,str(P/'python-libs'));import pefile,UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
m=json.loads((P/'latest-complete-survival-bundle.json').read_text());R=Path(m['run']);G=Path(m['game_path']);v=json.loads((P/'latest-version-port.json').read_text());sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
for f in m['files']:assert sha(f['source'])==sha(f['backup'])==f['original_sha256'];assert sha(f['staged'])==f['modified_sha256']
assert all(sha(p)==h for p,h in m['preserved_files'].items())
# Revert the appended XP patch, then every prior staged native edit.
f=m['files'][0];full=Path(f['staged']).read_bytes();b=bytearray(full)
for group in [m['xp_extension']['edits'],m['edits']]:
 for x in reversed(group):
  o=x['offset'];before=bytes.fromhex(x['before']);after=bytes.fromhex(x['after']);assert b[o:o+len(after)]==after;b[o:o+len(before)]=before
 if group is m['xp_extension']['edits']:b=b[:m['xp_extension']['source_dll_bytes']]
assert b==Path(f['backup']).read_bytes()
p=pefile.PE(data=full,fast_load=True);d=p.OPTIONAL_HEADER.DATA_DIRECTORY[3];rt=list(struct.iter_unpack('<III',p.get_data(d.VirtualAddress,d.Size)));assert rt==sorted(rt)
fn=m['xp_extension']['function'];assert (fn['rva'],fn['rva']+fn['bytes'],fn['unwind_rva']) in rt
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
f=m['files'][1];e=UnityPy.load(f['backup']);a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'));g=Gen(a.unity_version,generator='AssetStudio');g.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=g
before=a.objects[168].read_typetree();ce=UnityPy.load(f['staged']);ca=next(iter(ce.files.values()));ce.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'));ce.typetree_generator=g;after=ca.objects[168].read_typetree();rest=copy.deepcopy(after)
assert next(x for x in rest['matchSettings'] if x['id']==1051)['reactorCores']==[16000];next(x for x in rest['matchSettings'] if x['id']==1051)['reactorCores']=[40000]
for ch in m['mountain_antiair']['changes']:
 row=next(x for x in rest['cardDatas'] if x['id']==ch['id']);assert row[ch['field']]==ch['after'];row[ch['field']]=ch['before']
assert rest==before,'Unexpected config changes beyond solo health and 22 AA lists'
assert set(a.objects)==set(ca.objects);assert [i for i,o in ca.objects.items() if o.get_raw_data()!=a.objects[i].get_raw_data()]==[168]
assert before['mechExpDatas']==after['mechExpDatas'];assert next(x for x in before['matchSettings'] if x['id']==2051)==next(x for x in after['matchSettings'] if x['id']==2051)
assert [x['maxRound'] for x in after['surviveDifficultySettings']]==[100]*8;assert len(after['surviveDatas'])==800
report=dict(passed=True,tested_dll_sha256=m['files'][0]['modified_sha256'],tested_level0_sha256=f['modified_sha256'],native_all_edits_exactly_reversible_to_current_backup=True,only_solo_health_and_22_AA_lists_changed_in_assets=True,all_other_config_and_asset_objects_identical=True,kill_xp_source_values_and_promotion_costs_unchanged=True,coop_health_and_difficulty_settings_preserved=True,all_800_survival_wave_budgets_preserved=True,shared_assets_resources_metadata_CSV_hashes_verified=True,all_backups_verified=True,installed_files_unchanged=True)
(R/'bundle-preservation-validation.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
