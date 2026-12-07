"""Back up the current configuration and stage all existing unit technologies."""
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
SOURCE = ROOT / 'Mechabellum_Data/level0'
def sha(data): return hashlib.sha256(data).hexdigest()
baseline = json.loads((OUT / 'source-manifest.json').read_text(encoding='utf8'))
previous = json.loads((OUT / 'latest-crawler-mod.json').read_text(encoding='utf-8-sig'))
for rel, expected in baseline.items():
    allowed = {expected['sha256']}
    if rel == 'Mechabellum_Data/level0': allowed.add(previous['modified_sha256'])
    if sha((ROOT / rel).read_bytes()) not in allowed:
        raise RuntimeError(f'Source changed independently: {rel}')

original_file = SOURCE.read_bytes()
vanilla_file = Path(previous['backup']).read_bytes()
assert sha(vanilla_file) == baseline['Mechabellum_Data/level0']['sha256']
stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
run = OUT / 'all-unit-technologies' / stamp
backup = run / 'backup-before-all-tech/level0'
vanilla = run / 'backup-vanilla/level0'
staged = run / 'staged/level0'
for path, content in [(backup, original_file), (vanilla, vanilla_file)]:
    path.parent.mkdir(parents=True, exist_ok=False)
    path.write_bytes(content)
    assert path.read_bytes() == content
staged.parent.mkdir(parents=True, exist_ok=False)
print('BACKUPS', backup, vanilla, flush=True)

class LocalGenerator(TypeTreeGenerator):
    def get_nodes(self, assembly, fullname):
        nodes = super().get_nodes(assembly.removesuffix('.dll'), fullname)
        for node in nodes:
            if node.m_Name == 'm_Enabled' and node.m_Level == 1:
                node.m_MetaFlag |= 0x4000
        return nodes

env = UnityPy.load(str(SOURCE))
target = next(obj for obj in env.objects if obj.path_id == 168 and obj.assets_file.name == 'level0')
asset = target.assets_file
original_objects = {pid: obj.get_raw_data() for pid, obj in asset.objects.items()}
generator = LocalGenerator(asset.unity_version, generator='AssetStudio')
generator.load_il2cpp((ROOT / 'GameAssembly.dll').read_bytes(),
    (ROOT / 'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator = generator
tree = target.read_typetree()
expected_tree = copy.deepcopy(tree)
changes = []
for card in expected_tree['cardDatas']:
    available = card['technologies']
    before = card['defaultTechnologies'].copy()
    assert len(available) == len(set(available)), f'Duplicate available technology: {card["id"]}'
    assert len(before) == len(set(before)), f'Duplicate default technology: {card["id"]}'
    assert set(before).issubset(available), f'Unexpected default technology: {card["id"]}'
    missing = [tech for tech in available if tech not in before]
    if missing:
        card['defaultTechnologies'] = before + missing
        changes.append(dict(id=card['id'], name=card['name'], before=before,
                            after=card['defaultTechnologies'].copy(), added=missing))
    assert set(card['defaultTechnologies']) == set(available)
assert changes, 'No additional technologies to enable'
target.save_typetree(expected_tree)
modified_file = asset.save()
staged.write_bytes(modified_file)

check_env = UnityPy.load(str(staged))
check_target = next(obj for obj in check_env.objects if obj.path_id == 168 and obj.assets_file.name == 'level0')
check_asset = check_target.assets_file
assert set(check_asset.objects) == set(original_objects)
changed_objects = [pid for pid, obj in check_asset.objects.items()
                   if obj.get_raw_data() != original_objects[pid]]
assert changed_objects == [168], f'Unexpected changed objects: {changed_objects}'
node = generator.get_nodes_up('GRCore', 'GameRiver.ConfigDataContainer')
raw = check_target.get_raw_data()
decoded = read_typetree(node, EndianBinaryReader(raw, endian='<'), byte_size=len(raw), assetsfile=check_asset)
assert decoded == expected_tree, 'Staged semantic round-trip failed'
restored_tree = copy.deepcopy(decoded)
for change in changes:
    card = next(c for c in restored_tree['cardDatas'] if c['id'] == change['id'])
    card['defaultTechnologies'] = change['before']
assert restored_tree == tree, 'Unrelated configuration changed'
assert SOURCE.read_bytes() == original_file, 'Installation changed during staging'
manifest = dict(run=str(run), source=str(SOURCE), backup=str(backup), vanilla_backup=str(vanilla),
    staged=str(staged), original_sha256=sha(original_file), vanilla_sha256=sha(vanilla_file),
    modified_sha256=sha(modified_file), original_size=len(original_file), modified_size=len(modified_file),
    unit_definitions_checked=len(decoded['cardDatas']), changed_unit_definitions=len(changes),
    technologies_added=sum(len(c['added']) for c in changes), changed_object_ids=changed_objects,
    changes=changes, validation='All units have their full existing technology pool; only defaultTechnologies lists changed.',
    installed=False, in_game_tested=False)
(run / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=True, indent=2), encoding='utf8')
(OUT / 'latest-all-tech-mod.json').write_text(json.dumps(manifest, ensure_ascii=True, indent=2), encoding='utf8')
print(json.dumps({k:v for k,v in manifest.items() if k!='changes'}, indent=2), flush=True)
