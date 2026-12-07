"""Back up and stage a single Crawler configuration change; never installs it."""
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

# Stop if Steam has replaced any of the core files inspected for this build.
baseline = json.loads((OUT / 'source-manifest.json').read_text(encoding='utf8'))
for rel, expected in baseline.items():
    actual = sha((ROOT / rel).read_bytes())
    if actual != expected['sha256']:
        raise RuntimeError(f'Source changed since inspection: {rel}; inspect the new build first.')

original_file = SOURCE.read_bytes()
stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
run = OUT / 'crawler-six-tech' / stamp
backup = run / 'backup/level0'
staged = run / 'staged/level0'
backup.parent.mkdir(parents=True, exist_ok=False)
staged.parent.mkdir(parents=True, exist_ok=False)
backup.write_bytes(original_file)
assert sha(backup.read_bytes()) == sha(original_file), 'Backup verification failed'
print('BACKUP', backup, flush=True)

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
crawlers = [card for card in expected_tree['cardDatas'] if card['id'] == 10]
assert len(crawlers) == 1
crawler = crawlers[0]
assert crawler['mechID'] == 10
assert crawler['technologies'] == [10510, 180110, 2610, 2710, 10710, 3510]
before = crawler['defaultTechnologies'].copy()
assert before == [10510, 180110, 2610, 2710]
crawler['defaultTechnologies'] = crawler['technologies'].copy()
target.save_typetree(expected_tree)
modified_file = asset.save()
staged.write_bytes(modified_file)

# Reopen the actual staged file, check every object payload, then decode the
# changed object with the same explicit schema so external paths are irrelevant.
check_env = UnityPy.load(str(staged))
check_target = next(obj for obj in check_env.objects if obj.path_id == 168 and obj.assets_file.name == 'level0')
check_asset = check_target.assets_file
assert set(check_asset.objects) == set(original_objects), 'Object table changed'
changed_objects = [pid for pid, obj in check_asset.objects.items()
                   if obj.get_raw_data() != original_objects[pid]]
assert changed_objects == [168], f'Unexpected changed objects: {changed_objects}'
node = generator.get_nodes_up('GRCore', 'GameRiver.ConfigDataContainer')
raw = check_target.get_raw_data()
decoded = read_typetree(node, EndianBinaryReader(raw, endian='<'),
                       byte_size=len(raw), assetsfile=check_asset)
assert decoded == expected_tree, 'Staged semantic round-trip failed'
restored_tree = copy.deepcopy(decoded)
next(card for card in restored_tree['cardDatas'] if card['id'] == 10)['defaultTechnologies'] = before
assert restored_tree == tree, 'A field outside the intended list changed'
assert SOURCE.read_bytes() == original_file, 'Installation changed during staging'

manifest = dict(source=str(SOURCE), backup=str(backup), staged=str(staged),
    original_sha256=sha(original_file), modified_sha256=sha(modified_file),
    original_size=len(original_file), modified_size=len(modified_file),
    unity_version=asset.unity_version, changed_object_ids=changed_objects,
    change=dict(path='ConfigDataContainer.cardDatas[id=10].defaultTechnologies',
                before=before, after=crawler['defaultTechnologies']),
    validation='All other object payloads and all other decoded fields unchanged',
    installed=False, in_game_tested=False)
(run / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf8')
(OUT / 'latest-crawler-mod.json').write_text(json.dumps(dict(run=str(run), **manifest), indent=2), encoding='utf8')
print(json.dumps(manifest, indent=2), flush=True)
