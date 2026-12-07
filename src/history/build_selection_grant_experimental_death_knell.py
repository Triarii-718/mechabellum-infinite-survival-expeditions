"""Stage only OfficerData 90018 activeRound [1] -> [] against installed mods."""
from pathlib import Path
from datetime import datetime, timezone
import sys, json, copy, hashlib
OUT = Path(__file__).parent
sys.path.insert(0, str(OUT / 'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT = Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL = 'Mechabellum_Data/level0'
def sha(b): return hashlib.sha256(b).hexdigest()
source = (ROOT / REL).read_bytes()
assert sha(source) == 'ea7104b1698088eb58e28f0562c30ffaa7251ea0bc78a593d9ced09650f65851'
csv = OUT.parent / 'Mechabellum-Reinforcement-Items-Updated.csv'
preserved = {str(p): sha(p.read_bytes()) for p in [ROOT / 'GameAssembly.dll', csv]}
run = OUT / 'selection-grant-experimental-death-knell' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup = run / 'backup' / REL
backup.parent.mkdir(parents=True, exist_ok=True)
backup.write_bytes(source)
assert backup.read_bytes() == source
class Gen(TypeTreeGenerator):
    def get_nodes(self, a, n):
        nodes = super().get_nodes(a.removesuffix('.dll'), n)
        for x in nodes:
            if x.m_Name == 'm_Enabled' and x.m_Level == 1: x.m_MetaFlag |= 0x4000
        return nodes
env = UnityPy.load(str(ROOT / REL))
obj = next(x for x in env.objects if x.path_id == 168 and x.assets_file.name == 'level0')
asset = obj.assets_file
g = Gen(asset.unity_version, generator='AssetStudio')
g.load_il2cpp((ROOT / 'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
             (ROOT / 'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator = g
raw_before = {pid: x.get_raw_data() for pid, x in asset.objects.items()}
original = obj.read_typetree()
tree = copy.deepcopy(original)
matches = [x for x in tree['officerDatas'] if x['id'] == 90018]
assert len(matches) == 1
card = matches[0]
assert card['activeRound'] == [1] and card['canRepeated'] is True
assert card['unitID'] == [5203] and card['extraUnitLevel'] == 1
assert card['preventUnitReinforcements'] is False
before = copy.deepcopy(card)
card['activeRound'] = []
restored = copy.deepcopy(tree)
next(x for x in restored['officerDatas'] if x['id'] == 90018)['activeRound'] = [1]
assert restored == original, 'Unrelated configuration changed'
obj.save_typetree(tree)
stage = run / 'staged' / REL
stage.parent.mkdir(parents=True, exist_ok=True)
stage.write_bytes(asset.save())
check_env = UnityPy.load(str(stage))
check = next(x for x in check_env.objects if x.path_id == 168 and x.assets_file.name == 'level0')
assert set(check.assets_file.objects) == set(raw_before)
assert [pid for pid, x in check.assets_file.objects.items() if x.get_raw_data() != raw_before[pid]] == [168]
raw = check.get_raw_data()
assert read_typetree(g.get_nodes_up('GRCore', 'GameRiver.ConfigDataContainer'),
    EndianBinaryReader(raw, endian='<'), byte_size=len(raw), assetsfile=check.assets_file) == tree
assert (ROOT / REL).read_bytes() == source
assert all(sha(Path(p).read_bytes()) == h for p, h in preserved.items())
manifest = dict(run=str(run), game_path=str(ROOT), installed=False, in_game_tested=False,
    scope='Experimental Death Knell shared officer card: grant once on each selection',
    files=[dict(relative_path=REL, source=str(ROOT / REL), backup=str(backup), staged=str(stage),
        original_sha256=sha(source), modified_sha256=sha(stage.read_bytes()))],
    changes=[dict(table='officerDatas', id=90018, field='activeRound', before=[1], after=[])],
    card_before=before, card_after=card, preserved_files=preserved,
    validation=dict(only_requested_field_changed=True, other_asset_objects_byte_identical=True,
        unity_roundtrip_equal=True, repeatability_preserved=True))
for p in [run / 'manifest.json', OUT / 'latest-selection-grant-experimental-death-knell.json']:
    p.write_text(json.dumps(manifest, ensure_ascii=True, indent=2), encoding='utf8')
(run / 'README.txt').write_text(
    'Experimental Death Knell (OfficerData 90018): activeRound [1] -> [].\n'
    'Uses the existing immediate extra-unit grant on selection. canRepeated remains true.\n'
    'No per-round automatic grants; all other card fields and configuration are preserved.\n'
    'GameAssembly.dll and the edited reinforcement CSV are unchanged.\n'
    'Backup: ' + str(backup) + '\n', encoding='utf8')
print(json.dumps({k: v for k, v in manifest.items() if k not in ['card_before', 'card_after']}, indent=2))
