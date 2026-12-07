"""Copy template translations for extended Survival unit drops; stage only."""
from pathlib import Path
import sys,json,hashlib,copy,collections
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
pointer=P/'latest-native-reroll-bonuses.json';m=json.loads(pointer.read_text());R=Path(m['run']);G=Path(m['game_path'])
assert not m['installed'] and m['installation_deferred_by_user']
assert all(sha(f['staged'])==f['modified_sha256'] and sha(f['source'])==f['original_sha256'] for f in m['files'])
v=json.loads((P/'latest-version-port.json').read_text())
hist=json.loads((P/'latest-survival-unit-drops-98.json').read_text())
mapping=json.loads((Path(hist['run'])/'entry-mapping.json').read_text())
assert len(mapping)==2754
c=json.loads((R/'config-after.json').read_text());rows={x['id']:x for x in c['unitReinforceDatas']}
for x in mapping:
 a=copy.deepcopy(rows[x['new_id']]);b=rows[x['template_id']]
 assert a['activeRound']==x['round'] and set(a['limitedScene'])&{2,3}
 a['id']=b['id'];a['activeRound']=b['activeRound'];assert a==b
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  ns=super().get_nodes(a.removesuffix('.dll'),n)
  for x in ns:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return ns
f=m['files'][2];stage=Path(f['staged']);e=UnityPy.load(str(stage));a=next(iter(e.files.values()))
e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio')
gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
o=a.objects[2033];node=o._get_typetree_node();before=o.read_typetree();after=copy.deepcopy(before)
terms=after['mSource']['mTerms'];by={x['Term']:x for x in terms};assert len(by)==len(terms)
prefix='ConfigData/UnitReinforceData/'
missing=[];added=[]
for x in mapping:
 for field in ['name','description']:
  src=f"{prefix}{field}_{x['template_id']}";dst=f"{prefix}{field}_{x['new_id']}"
  assert src in by,src
  term=copy.deepcopy(by[src]);term['Term']=dst
  if dst in by:assert by[dst]==term
  else:missing.append(dst);added.append(term);terms.append(term);by[dst]=term
assert len(added)==5508
langs=after['mSource']['mLanguages'];english=next(i for i,x in enumerate(langs) if x['Name']=='English')
audit=[];untranslated=[]
for row in rows.values():
 if not set(row['limitedScene'])&{2,3} or row['activeRound'] not in range(2,99,3):continue
 keys=[f"{prefix}{field}_{row['id']}" for field in ['name','description']]
 if any(k not in by for k in keys):untranslated.append(dict(id=row['id'],round=row['activeRound'],missing=[k for k in keys if k not in by]))
 else:
  name=by[keys[0]]['Languages'][english]
  assert name and not any('\u4e00'<=ch<='\u9fff' for ch in name),(row['id'],name)
  audit.append(dict(id=row['id'],round=row['activeRound'],english_name=name))
assert not untranslated,untranslated[:10]
assert terms[:-len(added)]==before['mSource']['mTerms']
restored=copy.deepcopy(after);restored['mSource']['mTerms']=before['mSource']['mTerms'];assert restored==before
raw={pid:x.get_raw_data() for pid,x in a.objects.items()}
stage_backup=R/'staged-history/resources.before-late-localization.assets';stage_backup.parent.mkdir(exist_ok=True)
if stage_backup.exists():assert sha(stage_backup)==sha(stage)
else:stage_backup.write_bytes(stage.read_bytes())
o.save_typetree(after);candidate=stage.with_name(stage.name+'.candidate');candidate.write_bytes(a.save())
ce=UnityPy.load(str(candidate));ca=next(iter(ce.files.values()));co=ca.objects[2033]
assert set(ca.objects)==set(raw)
changed=[pid for pid,x in ca.objects.items() if x.get_raw_data()!=raw[pid]];assert changed==[2033]
b=co.get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
assert all(sha(x['staged'])==x['modified_sha256'] and sha(x['source'])==x['original_sha256'] for x in m['files'])
stage.write_bytes(candidate.read_bytes());f['modified_sha256']=sha(stage)
report=dict(passed=True,first_affected_round=20,added_translation_terms=len(added),extended_packages=len(mapping),
 rounds=sorted({x['round'] for x in mapping}),survival_scheduled_packages_checked=len(audit),missing_terms_after=untranslated,
 source_languages_copied=len(langs),all_existing_terms_preserved=True,only_changed_asset_objects=changed,
 serialization_roundtrip_equal=True,staged_resources_sha256=f['modified_sha256'],live_game_unchanged=True,
 english_labels=audit,source_mapping=str(Path(hist['run'])/'entry-mapping.json'))
report_path=R/'late-localization-validation.json';report_path.write_text(json.dumps(report,indent=2),encoding='utf8')
m['late_unit_drop_localization']=dict(report=str(report_path),added_translation_terms=len(added),extended_packages=len(mapping),first_affected_round=20)
m['validation']['late_unit_drop_translations_verified']=True
for p in [pointer,R/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps({k:v for k,v in report.items() if k!='english_labels'},indent=2))
