"""Validate and stage regular reinforcement CSV edits without changing other mods."""
from pathlib import Path
from datetime import datetime,timezone
import copy,csv,hashlib,json,re,sys,collections
OUT=Path(__file__).resolve().parent
sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
RESTORE_INCOME='--restore-income' in sys.argv
args=[a for a in sys.argv[1:] if a!='--restore-income']
CSV=Path(args[0]) if args else OUT.parent/'Mechabellum-Reinforcement-Items.csv'
REL='Mechabellum_Data/level0'
def sha(data):return hashlib.sha256(data).hexdigest()
base=json.loads((OUT/'reinforcement-catalog-input.json').read_text(encoding='utf8'))
headers=base['headers'];keys=['SourceObjectID','SourceTable','ItemID']
baseline={tuple(str(r[headers.index(k)]) for k in keys):dict(zip(headers,map(str,r))) for r in base['rows']}
with CSV.open(encoding='utf-8-sig',newline='') as f:
    reader=csv.DictReader(f)
    assert reader.fieldnames==headers,'CSV headers differ from the export'
    rows=list(reader)
assert len(rows)==len(baseline),'CSV record count changed; disable rows instead of deleting them'
scalar={'Level':'level','Supply':'supply','EarliestRound':'earliestRound','LatestRound':'latestRound',
        'CanRepeated':'canRepeated','Scope':'scope','AppearCondition':'appearCondition',
        'LimitedUnOwnMech':'limitedUnOwnMech','LimitedOwnMech':'limitedOwnMech','CantAllBeGroup':'cantAllBeGroup'}
editable=set(scalar)|{'SurvivalSolo','SurvivalCoop','AppearConditionParameter','ModeCodes'}
seen=set();csv_changes=[]
known_modes={int(v) for row in baseline.values() for v in row['ModeCodes'].split(';') if v}
known_modes.update(range(10))
def integer(value,column):
    assert isinstance(value,str) and re.fullmatch(r'-?\d+',value.strip()),f'Invalid integer in {column}: {value!r}'
    result=int(value)
    assert -(2**31)<=result<2**31,f'Integer out of range in {column}'
    return result
def ints(value,column):return [] if not value.strip() else [integer(v,column) for v in value.split(';')]
for line,row in enumerate(rows,2):
    assert None not in row and all(v is not None for v in row.values()),f'Malformed CSV line {line}'
    key=tuple(row[k] for k in keys)
    assert key in baseline and key not in seen,f'Unknown or duplicate item at line {line}: {key}'
    seen.add(key)
    for field in headers:
        if row[field]!=baseline[key][field]:
            assert field in editable,f'Reference column changed: {field}, item {key}'
            csv_changes.append(dict(key=key,name=row['Name'],column=field,before=baseline[key][field],after=row[field]))
    for field in ['SurvivalSolo','SurvivalCoop','CanRepeated']:assert integer(row[field],field) in [0,1]
    assert integer(row['Scope'],'Scope') in [0,1,2,3]
    assert integer(row['Level'],'Level') in range(0,6)
    for field in ['EarliestRound','LatestRound']:assert integer(row[field],field)>=0
    if row['AppearCondition']:assert integer(row['AppearCondition'],'AppearCondition') in [0,1,2]
    assert all(v in known_modes for v in ints(row['ModeCodes'],'ModeCodes'))
assert seen==set(baseline)

source=(ROOT/REL).read_bytes()
known=['6281e9b176f278c0dfd98b4f082b4a6b8826e3d80023fb3093346bd50d3a1ddf',
       'd7f340220f9c1229c4c6456ec74f8c49d41a4ca780b8348dad845fca4ab85653']
record_path=OUT/'latest-reinforcement-csv-import.json'
if record_path.exists():
    previous=json.loads(record_path.read_text(encoding='utf-8-sig'))
    if previous.get('installed'):known.append(previous['files'][0]['modified_sha256'])
recovery_record=OUT/'latest-reusable-field-recovery.json'
if recovery_record.exists():
    recovery=json.loads(recovery_record.read_text(encoding='utf-8-sig'))
    if recovery.get('installed'):known.append(recovery['files'][0]['modified_sha256'])
unit_drop_record=OUT/'latest-survival-unit-drops-98.json'
if unit_drop_record.exists():
    unit_drops=json.loads(unit_drop_record.read_text(encoding='utf-8-sig'))
    if unit_drops.get('installed'):known.append(unit_drops['files'][0]['modified_sha256'])
unrestricted_record=OUT/'latest-unrestricted-unit-upgrade-cards.json'
if unrestricted_record.exists():
    unrestricted=json.loads(unrestricted_record.read_text(encoding='utf-8-sig'))
    if unrestricted.get('installed'):known.append(unrestricted['files'][0]['modified_sha256'])
unit_blocker_record=OUT/'latest-allow-upgraded-unit-drops.json'
if unit_blocker_record.exists():
    unit_blockers=json.loads(unit_blocker_record.read_text(encoding='utf-8-sig'))
    if unit_blockers.get('installed'):known.append(unit_blockers['files'][0]['modified_sha256'])
death_knell_drops_record=OUT/'latest-repeatable-normal-death-knell-drops.json'
if death_knell_drops_record.exists():
    death_knell_drops=json.loads(death_knell_drops_record.read_text(encoding='utf-8-sig'))
    if death_knell_drops.get('installed'):known.append(death_knell_drops['files'][0]['modified_sha256'])
selection_grant_record=OUT/'latest-selection-grant-experimental-death-knell.json'
if selection_grant_record.exists():
    selection_grant=json.loads(selection_grant_record.read_text(encoding='utf-8-sig'))
    if selection_grant.get('installed'):known.append(selection_grant['files'][0]['modified_sha256'])
assert sha(source) in known,'Installed file changed independently; refusing to overwrite'
run=OUT/'reinforcement-csv-imports'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=run/'backup'/REL;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(source)
assert backup.read_bytes()==source
csv_bytes=CSV.read_bytes();(run/'edited-items.csv').write_bytes(csv_bytes)

class LocalGenerator(TypeTreeGenerator):
    def get_nodes(self,assembly,fullname):
        nodes=super().get_nodes(assembly.removesuffix('.dll'),fullname)
        for n in nodes:
            if n.m_Name=='m_Enabled' and n.m_Level==1:n.m_MetaFlag|=0x4000
        return nodes
env=UnityPy.load(str(ROOT/REL))
asset=next(x.assets_file for x in env.objects if x.path_id==168 and x.assets_file.name=='level0')
gen=LocalGenerator(asset.unity_version,generator='AssetStudio')
gen.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
               (ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator=gen
raw_before={pid:obj.get_raw_data() for pid,obj in asset.objects.items()}
original={pid:asset.objects[pid].read_typetree() for pid in [168,175,196]}
trees=copy.deepcopy(original);changes=[]
for row in rows:
    pid=int(row['SourceObjectID']);table=row['SourceTable'];ident=int(row['ItemID'])
    assert pid in trees and table in trees[pid]
    assert table not in ['unitReinforceDatas','unitReinforceRoundPool','surviveTroopDatas']
    matches=[x for x in trees[pid][table] if x['id']==ident]
    assert len(matches)==1
    target=matches[0];desired={}
    for column,field in scalar.items():
        if row[column]=='':
            assert field not in target,f'Missing value: {column}, item {ident}'
            continue
        value=integer(row[column],column)
        assert field in target
        if isinstance(target[field],bool):value=bool(value)
        desired[field]=value
    if 'appearConditionParameter' in target:
        desired['appearConditionParameter']=ints(row['AppearConditionParameter'],'AppearConditionParameter')
    else:assert not row['AppearConditionParameter']
    modes=ints(row['ModeCodes'],'ModeCodes')
    # An empty allow-list means all modes. Expand it only if an exclusion is needed.
    solo=integer(row['SurvivalSolo'],'SurvivalSolo');coop=integer(row['SurvivalCoop'],'SurvivalCoop')
    if not modes and (not solo or not coop):modes=sorted(known_modes)
    if modes:
        for mode,enabled in [(2,solo),(3,coop)]:
            if enabled and mode not in modes:modes.append(mode)
            elif not enabled:modes=[x for x in modes if x!=mode]
    assert modes or (solo and coop),'Cannot represent excluding every mode with an empty allow-list'
    assert len(modes)==len(set(modes)),'Duplicate mode code'
    desired['limitedScene']=modes
    for field,value in desired.items():
        if target[field]!=value:
            changes.append(dict(object_id=pid,table=table,id=ident,name=row['Name'],field=field,before=copy.deepcopy(target[field]),after=value))
            target[field]=value
if RESTORE_INCOME:
    stock=json.loads((OUT/'ConfigDataContainer.json').read_text(encoding='utf8'))
    for table in ['surviveDifficultySettings','matchSettings']:
        for target in trees[168][table]:
            if table=='matchSettings' and target['id'] not in [1051,2051]:continue
            old=next(x for x in stock[table] if x['id']==target['id'])
            assert target['firstRoundSupply']==old['firstRoundSupply']==200
            assert target['roundSupplyIncreaseValue']==old['roundSupplyIncreaseValue']==200
            if target['maxRoundSupply']!=old['maxRoundSupply']:
                changes.append(dict(object_id=168,table=table,id=target['id'],name='Restore original Survival income cap',field='maxRoundSupply',before=target['maxRoundSupply'],after=old['maxRoundSupply']))
                target['maxRoundSupply']=old['maxRoundSupply']
assert changes,'CSV and income already match the installed settings'
reverted=copy.deepcopy(trees)
for c in changes:
    next(x for x in reverted[c['object_id']][c['table']] if x['id']==c['id'])[c['field']]=c['before']
assert reverted==original
changed_ids=sorted({c['object_id'] for c in changes})
for pid in changed_ids:asset.objects[pid].save_typetree(trees[pid])
modified=asset.save();stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(modified)
check_env=UnityPy.load(str(stage));check_env.typetree_generator=gen
check_asset=next(x.assets_file for x in check_env.objects if x.path_id==168 and x.assets_file.name=='level0')
assert set(check_asset.objects)==set(raw_before)
assert sorted(pid for pid,obj in check_asset.objects.items() if obj.get_raw_data()!=raw_before[pid])==changed_ids
classes={168:'ConfigDataContainer',175:'CommanderSkillGroupData',196:'EquipmentGroupData'}
for pid in trees:
    raw=check_asset.objects[pid].get_raw_data()
    decoded=read_typetree(gen.get_nodes_up('GRCore','GameRiver.'+classes[pid]),EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check_asset)
    assert decoded==trees[pid]
assert (ROOT/REL).read_bytes()==source and CSV.read_bytes()==csv_bytes,'Input changed during staging'
counts=dict(collections.Counter(c['field'] for c in changes))
manifest=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
    csv_source=str(CSV),csv_sha256=sha(csv_bytes),csv_edits=csv_changes,changes=changes,
    files=[dict(relative_path=REL,source=str(ROOT/REL),backup=str(backup),staged=str(stage),original_sha256=sha(source),modified_sha256=sha(modified))],
    summary=dict(csv_rows=len(rows),changed_items=len({(c['object_id'],c['table'],c['id']) for c in changes}),changed_fields=counts,changed_objects=changed_ids),
    restored_original_survival_income=RESTORE_INCOME,
    validation='CSV identities and editable values validated; serialized output re-read and compared; only requested item fields and explicitly requested Survival income caps changed; all other serialized objects and configuration retained.')
for path in [run/'manifest.json',record_path]:path.write_text(json.dumps(manifest,indent=2),encoding='utf8')
print(json.dumps({k:v for k,v in manifest.items() if k not in ['changes','csv_edits']},indent=2))
