"""Stage no-durability and 10x player starting health on the current Survival mod."""
from pathlib import Path
from datetime import datetime, timezone
import copy, hashlib, json, sys

OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(OUT / 'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader

ROOT = Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL = 'Mechabellum_Data/level0'
EXPECTED = '56b65c661e21b4f26331a6f554c2691130682be7a3c0702f17b7114c063513a0'
FIX_UNIT_DURABILITY = '--fix-unit-durability' in sys.argv
RESTORE_DIFFICULTY_FLAGS = '--restore-difficulty-flags' in sys.argv
ALLOW_OWNED_UPGRADES = '--allow-owned-unit-upgrades' in sys.argv
UNCAP_SURVIVAL_INCOME = '--uncap-survival-income' in sys.argv
REUSABLE_FIELD_RECOVERY = '--reusable-field-recovery' in sys.argv
assert sum([FIX_UNIT_DURABILITY, RESTORE_DIFFICULTY_FLAGS, ALLOW_OWNED_UPGRADES, UNCAP_SURVIVAL_INCOME, REUSABLE_FIELD_RECOVERY]) <= 1, 'Choose one operation'
if FIX_UNIT_DURABILITY:
    EXPECTED = '105d7d9656690a1683cc49ebeeb942aed43cdfa407d3ad0f7bf388e90c1c37fc'
if RESTORE_DIFFICULTY_FLAGS:
    EXPECTED = 'c41b4c4f3dd89e6c74231cefb6de5d16b0f2dab3df54e1ae47e358e8855afb01'
if ALLOW_OWNED_UPGRADES:
    EXPECTED = 'f5b30f0ead17579bb845a9e64aa28b64c6d69b1c52210630920b803e14e22123'
if UNCAP_SURVIVAL_INCOME:
    EXPECTED = '57802e3c1e921f475716ea32bcc9fcd45a4fc5bb5ddfb97d6acf69102d35b87c'
if REUSABLE_FIELD_RECOVERY:
    EXPECTED = 'b59b2e148fd1a37c384d83f409787f9d6cda5a1f05952d58cbbc10eda4f0f6b3'
def sha(data): return hashlib.sha256(data).hexdigest()
source = (ROOT / REL).read_bytes()
assert sha(source) == EXPECTED, 'Unexpected installed configuration; refusing to overwrite'
category = 'survival-unit-durability-fix' if FIX_UNIT_DURABILITY else 'survival-comfort'
if RESTORE_DIFFICULTY_FLAGS:
    category = 'survival-original-difficulty-flags'
if ALLOW_OWNED_UPGRADES:
    category = 'allow-owned-unit-upgrades'
if UNCAP_SURVIVAL_INCOME:
    category = 'survival-uncapped-income'
if REUSABLE_FIELD_RECOVERY:
    category = 'reusable-field-recovery'
run = OUT / category / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup = run / 'backup' / REL
backup.parent.mkdir(parents=True, exist_ok=True)
backup.write_bytes(source)
assert backup.read_bytes() == source

class LocalGenerator(TypeTreeGenerator):
    def get_nodes(self, assembly, fullname):
        nodes = super().get_nodes(assembly.removesuffix('.dll'), fullname)
        for node in nodes:
            if node.m_Name == 'm_Enabled' and node.m_Level == 1:
                node.m_MetaFlag |= 0x4000
        return nodes

env = UnityPy.load(str(ROOT / REL))
target = next(x for x in env.objects if x.path_id == 168 and x.assets_file.name == 'level0')
asset = target.assets_file
raw_before = {pid: obj.get_raw_data() for pid, obj in asset.objects.items()}
generator = LocalGenerator(asset.unity_version, generator='AssetStudio')
generator.load_il2cpp((ROOT / 'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
                     (ROOT / 'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator = generator
original = target.read_typetree()
tree = copy.deepcopy(original)
assert len(tree['surviveDifficultySettings']) == 8
assert all(x['maxRound'] == 100 for x in tree['surviveDifficultySettings'])
assert len(tree['surviveDatas']) == 800
changes = []
if REUSABLE_FIELD_RECOVERY:
    skills=asset.objects[175].read_typetree()['sellUnitCommanderSkills']
    reusable=next(x for x in skills if x['id']==900010)
    assert reusable['releaseInterval']==-1 and reusable['initialCoolDown']==0
    assert reusable['priceRate']==10000 and reusable['refundUpgradeSupply']
    blueprint=next(x for x in tree['blueprints'] if x['id']==2)
    assert blueprint['mapID']==900001 and blueprint['supply']==100 and blueprint['bpType']==2
    changes.append(dict(table='blueprints',id=2,field='mapID',before=900001,after=900010))
    blueprint['mapID']=900010
elif UNCAP_SURVIVAL_INCOME:
    ceiling = 2**31 - 1
    for row in tree['surviveDifficultySettings']:
        assert row['firstRoundSupply'] == 200 and row['roundSupplyIncreaseValue'] == 200
        assert row['maxRoundSupply'] == 1000
        changes.append(dict(table='surviveDifficultySettings', id=row['id'], field='maxRoundSupply', before=row['maxRoundSupply'], after=ceiling))
        row['maxRoundSupply'] = ceiling
    # Also cover Survival initialization paths that read the match settings.
    for ident, old_cap in [(1051, 2000), (2051, 2000)]:
        row = next(x for x in tree['matchSettings'] if x['id'] == ident)
        assert row['firstRoundSupply'] == 200 and row['roundSupplyIncreaseValue'] == 200
        assert row['maxRoundSupply'] == old_cap
        changes.append(dict(table='matchSettings', id=ident, field='maxRoundSupply', before=old_cap, after=ceiling))
        row['maxRoundSupply'] = ceiling
    assert len(changes) == 10
    for difficulty in tree['surviveDifficultySettings']:
        incomes = [min(difficulty['firstRoundSupply'] + (r-1)*difficulty['roundSupplyIncreaseValue'], difficulty['maxRoundSupply']) for r in range(1, 101)]
        assert incomes == [200*r for r in range(1, 101)]
elif ALLOW_OWNED_UPGRADES:
    assert all(x['durability'] == -1 for x in tree['surviveUnitDatas'])
    for row in tree['officerDatas']:
        if row['appearCondition'] == 1:
            assert row['unitID'] and row['typeID'] > 0 and not row['appearConditionParameter']
            changes.append(dict(table='officerDatas', id=row['id'], field='appearCondition', before=1, after=0))
            row['appearCondition'] = 0
    assert len(changes) == 34
elif RESTORE_DIFFICULTY_FLAGS:
    stock = json.loads((OUT / 'ConfigDataContainer.json').read_text(encoding='utf8'))
    stock_flags = {x['id']: x['durability'] for x in stock['surviveDifficultySettings']}
    assert stock_flags == {1: False, **{i: True for i in range(2, 9)}}
    assert all(not x['durability'] for x in tree['surviveDifficultySettings'])
    assert len(tree['surviveUnitDatas']) == 272
    assert all(x['durability'] == -1 for x in tree['surviveUnitDatas'])
    assert next(x for x in tree['matchSettings'] if x['id'] == 1051)['reactorCores'] == [40000]
    assert next(x for x in tree['matchSettings'] if x['id'] == 2051)['reactorCores'] == [30000, 30000, 1, 1]
    for row in tree['surviveDifficultySettings']:
        value = stock_flags[row['id']]
        if row['durability'] != value:
            changes.append(dict(table='surviveDifficultySettings', id=row['id'], field='durability', before=row['durability'], after=value))
            row['durability'] = value
    assert len(changes) == 7
elif FIX_UNIT_DURABILITY:
    rows = tree['surviveUnitDatas']
    assert len(rows) == 272
    assert {x['difficulty'] for x in rows} == set(range(1, 9))
    assert all(x['durability'] == -1 for x in rows if x['difficulty'] == 1)
    for row in rows:
        if row['durability'] != -1:
            changes.append(dict(table='surviveUnitDatas', id=row['id'], field='durability',
                                before=row['durability'], after=-1))
            row['durability'] = -1
    assert len(changes) == 238 and all(x['durability'] == -1 for x in rows)
    for difficulty in range(1, 9):
        assert len([x for x in rows if x['difficulty'] == difficulty]) == 34
    assert all(not x['durability'] for x in tree['surviveDifficultySettings'])
    assert next(x for x in tree['matchSettings'] if x['id'] == 1051)['reactorCores'] == [40000]
    assert next(x for x in tree['matchSettings'] if x['id'] == 2051)['reactorCores'] == [30000, 30000, 1, 1]
else:
    for row in tree['surviveDifficultySettings']:
        changes.append(dict(table='surviveDifficultySettings', id=row['id'], field='durability',
                            before=row['durability'], after=False))
        row['durability'] = False
    for ident, before, after in [(1051, [4000], [40000]), (2051, [3000, 3000, 1, 1], [30000, 30000, 1, 1])]:
        row = next(x for x in tree['matchSettings'] if x['id'] == ident)
        assert row['reactorCores'] == before
        row['reactorCores'] = after
        changes.append(dict(table='matchSettings', id=ident, field='reactorCores', before=before, after=after))

# Reverting exactly the requested fields must reproduce the complete source tree.
reverted = copy.deepcopy(tree)
for change in changes:
    row = next(x for x in reverted[change['table']] if x['id'] == change['id'])
    row[change['field']] = change['before']
assert reverted == original
target.save_typetree(tree)
modified = asset.save()
staged = run / 'staged' / REL
staged.parent.mkdir(parents=True, exist_ok=True)
staged.write_bytes(modified)
check_env = UnityPy.load(str(staged))
check = next(x for x in check_env.objects if x.path_id == 168 and x.assets_file.name == 'level0')
assert set(check.assets_file.objects) == set(raw_before)
assert [pid for pid, obj in check.assets_file.objects.items() if obj.get_raw_data() != raw_before[pid]] == [168]
raw = check.get_raw_data()
decoded = read_typetree(generator.get_nodes_up('GRCore', 'GameRiver.ConfigDataContainer'),
                        EndianBinaryReader(raw, endian='<'), byte_size=len(raw), assetsfile=check.assets_file)
assert decoded == tree
assert (ROOT / REL).read_bytes() == source, 'Installed file changed while staging'
manifest = dict(run=str(run), game_path=str(ROOT), installed=False, in_game_tested=False,
    files=[dict(relative_path=REL, source=str(ROOT / REL), backup=str(backup), staged=str(staged),
                original_sha256=sha(source), modified_sha256=sha(modified))], changes=changes,
    validation=('Re-read serialized output matches expected data; only object 168 changed; only 238 per-unit durability values changed to -1; 10x health and all 800 wave rules retained.' if FIX_UNIT_DURABILITY else 'Re-read serialized output matches expected data; only object 168 changed; only durability and player Survival reactorCores fields differ; all 800 wave rules retained.'))
record_name = 'latest-survival-unit-durability-fix.json' if FIX_UNIT_DURABILITY else 'latest-survival-comfort.json'
if RESTORE_DIFFICULTY_FLAGS:
    record_name = 'latest-survival-original-difficulty-flags.json'
    manifest['validation'] = 'Re-read serialized output matches expected data; only seven difficulty flags restored to stock values; all 272 unlimited per-unit durability settings, 10x health, and all other configuration retained.'
    assert len(source) == len(modified)
    differences = [(a, b) for a, b in zip(source, modified) if a != b]
    assert differences == [(0, 1)] * 7, 'Unexpected binary changes beyond the seven flags'
    manifest['changed_file_bytes'] = len(differences)
if ALLOW_OWNED_UPGRADES:
    record_name = 'latest-allow-owned-unit-upgrades.json'
    manifest['validation'] = 'Only the appearCondition on 34 unit-upgrade officer cards changed from 1 to 0. All effects, other conditions, unit drops, unlimited durability, health, difficulty flags and wave rules retained. Shared card definitions apply across offline modes.'
    assert len(source) == len(modified)
    differences = [(a, b) for a, b in zip(source, modified) if a != b]
    assert differences == [(1, 0)] * 34, 'Unexpected binary changes'
    manifest['changed_file_bytes'] = len(differences)
if UNCAP_SURVIVAL_INCOME:
    record_name = 'latest-survival-uncapped-income.json'
    manifest['validation'] = 'Only maxRoundSupply changed in all eight Survival difficulty rows and both Survival match-setting rows; serialized output re-read and compared; starting supply 200 and increment 200 preserved; all other mods retained.'
    manifest['income_policy'] = dict(first_round_supply=200, per_round_increase=200, ceiling=2**31-1, round_100_income=20000)
if REUSABLE_FIELD_RECOVERY:
    record_name = 'latest-reusable-field-recovery.json'
    assert len(source)==len(modified)
    differences=[(a,b) for a,b in zip(source,modified) if a!=b]
    assert differences==[(0xa1,0xaa)], 'Unexpected changes beyond the blueprint skill reference'
    manifest['validation']='Only the Research Center blueprint 2 skill reference changed from 900001 to 900010; serialized output re-read and compared; exactly one byte changed; 100-supply research cost and all other mods retained.'
    manifest['changed_file_bytes']=1
    manifest['scope']='All modes using the shared Research Center Field Recovery blueprint'
for path in [run / 'manifest.json', OUT / record_name]:
    path.write_text(json.dumps(manifest, indent=2), encoding='utf8')
print(json.dumps({k: v for k, v in manifest.items() if k != 'changes'}, indent=2))
print('Changed fields:', len(changes))
