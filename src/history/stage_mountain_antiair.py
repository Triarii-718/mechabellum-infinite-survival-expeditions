from pathlib import Path
import json,copy,hashlib,sys
P=Path.cwd();sys.path.insert(0,str(P/'python-libs'));import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
ptr=P/'latest-solo-opening-fixes.json';m=json.loads(ptr.read_text());assert not m['installed'];v=json.loads((P/'latest-version-port.json').read_text());R=Path(m['run']);G=Path(m['game_path']);f=next(x for x in m['files'] if x['relative_path'].endswith('/level0'));stage=Path(f['staged']);source=stage.read_bytes();assert hashlib.sha256(source).hexdigest()==f['modified_sha256']
e=UnityPy.load(str(stage));a=next(iter(e.files.values()));e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
g=Gen(a.unity_version,generator='AssetStudio');g.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=g
before=a.objects[168].read_typetree();after=copy.deepcopy(before);tech=next(x for x in a.objects[193].read_typetree()['airAttackTechnologyDatas'] if x['id']==312002)
assert tech['damageChangeRate']==[{'m_rawValue':-1717986918}] and tech['supply']==300 and tech['targetSkillID']==0 and tech['mainSkillEffect'] and not tech['extraSkillEffect'];assert tech['descParams']=='40'
old=json.loads((P/'latest-shared-antiair-tech.json').read_text());changes=[]
for c in old['changes']:
 row=next(x for x in after['cardDatas'] if x['id']==c['id'])
 for key in ['technologies','defaultTechnologies']:
  assert row[key].count(3115)==1 and 312002 not in row[key];pre=row[key][:];row[key]=[312002 if x==3115 else x for x in row[key]];changes.append(dict(id=c['id'],name=c['name'],field=key,before=pre,after=row[key][:]))
assert len(changes)==22
revert=copy.deepcopy(after)
for c in changes:next(x for x in revert['cardDatas'] if x['id']==c['id'])[c['field']]=c['before']
assert revert==before
assert next(x for x in after['cardDatas'] if x['id']==15)['technologies']==next(x for x in before['cardDatas'] if x['id']==15)['technologies']
raw={i:o.get_raw_data() for i,o in a.objects.items()};a.objects[168].save_typetree(after);out=a.save();history=R/'stage-history/before-mountain-antiair/Mechabellum_Data/level0';history.parent.mkdir(parents=True,exist_ok=True);history.write_bytes(source);stage.write_bytes(out)
check=UnityPy.load(str(stage));check.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'));check.typetree_generator=g;ca=next(iter(check.files.values()));assert ca.objects[168].read_typetree()==after;assert [i for i,o in ca.objects.items() if o.get_raw_data()!=raw[i]]==[168]
assert next(x for x in after['matchSettings'] if x['id']==1051)['reactorCores']==[16000];assert next(x for x in after['matchSettings'] if x['id']==2051)['reactorCores']==[30000,30000,1,1]
f['modified_sha256']=hashlib.sha256(out).hexdigest();m['mountain_antiair']=dict(from_id=3115,to_id=312002,damage_penalty_percent=40,supply=300,standard_units=[dict(id=c['id'],name=c['name']) for c in old['changes']],changes=changes,shared_tech_definitions_unchanged=True,arclight_original_unchanged=True,rhino_sandworm_antiair_unchanged=True,prior_staged_file=str(history))
m['fixes'].append('Replace added AA tech 3115 with existing Mountain tech 312002 on 11 standard units; 40% main-weapon damage penalty and cost 300.')
m['validation'].update(mountain_antiair_serialization_roundtrip=True,mountain_antiair_only_22_lists_changed=True,staged_solo_health_and_all_prior_mods_preserved=True)
for p in [ptr,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,technology=312002,penalty='40%',units=len(old['changes']),only_22_lists_changed=True,game_untouched=True)))
