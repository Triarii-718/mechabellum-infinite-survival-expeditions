"""Replace temporary 10-99 TMP labels with badges spliced from stock rank art."""
from pathlib import Path
from datetime import datetime, timezone
import copy, hashlib, json, shutil, struct, sys, uuid
P = Path(__file__).resolve().parent
sys.path.insert(0, str(P / 'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
from PIL import Image
from rank_badge_art import make_badges, BADGE_SIZE

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def ptr(pid):
    return dict(m_FileID=0, m_PathID=pid)

def f32(n):
    return struct.unpack('<f', struct.pack('<f', n))[0]

previous = json.loads((P / 'latest-experimental-knell-size-fix.json').read_text())
assert previous['installed']
expected = {f['source']: f['modified_sha256'] for f in previous['files']}
expected.update(previous['preserved_files'])
assert all(sha(p) == h for p, h in expected.items()), 'Installed baseline changed'
G = Path(previous['game_path'])
rel = 'Mechabellum_Data/sharedassets0.assets'
R = P / 'level99-rank-art' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
R.mkdir(parents=True)
backup = R / 'backup' / rel
backup.parent.mkdir(parents=True)
shutil.copyfile(G / rel, backup)
assert sha(backup) == expected[str(G / rel)]
v = json.loads((P / 'latest-version-port.json').read_text())

class Gen(TypeTreeGenerator):
    def get_nodes(self, a, n):
        nodes = super().get_nodes(a.removesuffix('.dll'), n)
        for x in nodes:
            if x.m_Name == 'm_Enabled' and x.m_Level == 1:
                x.m_MetaFlag |= 0x4000
        return nodes

env = UnityPy.load(str(backup))
a = next(iter(env.files.values()))
# Original sprites still resolve their unchanged external stream in the game.
env.path = str(G / 'Mechabellum_Data')
env.load_file(str(G / 'Mechabellum_Data/globalgamemanagers.assets'))
gen = Gen(a.unity_version, generator='AssetStudio')
gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(), Path(v['files'][3]['source']).read_bytes())
env.typetree_generator = gen
ids = set(a.objects)
original_hashes = {pid: hashlib.sha256(o.get_raw_data()).hexdigest() for pid, o in a.objects.items()}
original_nodes = {}
original_trees = {}
trees = {}
added = []
next_id = max(ids) + 1

def save(pid, tree):
    obj = a.objects[pid]
    if pid not in original_nodes:
        original_nodes[pid] = obj._get_typetree_node()
    if pid in ids and pid not in original_trees:
        original_trees[pid] = obj.read_typetree()
    obj.save_typetree(tree)
    trees[pid] = copy.deepcopy(tree)

def clone(pid, tree):
    global next_id
    obj = copy.copy(a.objects[pid])
    obj.path_id = next_id
    next_id += 1
    assert obj.path_id not in a.objects
    a.objects[obj.path_id] = obj
    added.append(obj.path_id)
    save(obj.path_id, tree)
    return obj.path_id

art = R / 'art'
art.mkdir()
badges = make_badges(a, art)
atlas = Image.new('RGBA', (1024, 1024))
rects = {}
for n, (level, badge) in enumerate(badges.items()):
    x = (n % 9) * 112 + 4
    top = (n // 9) * 56 + 4
    atlas.alpha_composite(badge, (x, top))
    rects[level] = (x, atlas.height - top - badge.height, *badge.size)
atlas.save(art / 'rank-atlas.png')
texture_template = next(o for o in a.objects.values() if o.type.name == 'Texture2D')
texture_id = clone(texture_template.path_id, copy.deepcopy(texture_template.read_typetree()))
texture = a.objects[texture_id].read()
texture.m_Name = 'OfflineMod_RankBadges_10_99'
texture.set_image(atlas, target_format=4, mipmap_count=1)  # lossless RGBA32
texture.m_IsReadable = False
texture.m_StreamingMipmaps = False
texture.m_StreamingMipmapsPriority = 0
texture.m_ColorSpace = 1  # Match the stock UI_MainUI sprite atlas (sRGB).
texture.m_TextureSettings.m_FilterMode = 1
texture.m_TextureSettings.m_Aniso = 1
texture.m_TextureSettings.m_WrapU = 1
texture.m_TextureSettings.m_WrapV = 1
texture.m_TextureSettings.m_WrapW = 1
texture.save()
raw_texture = a.objects[texture_id].data
assert raw_texture is not None
trees[texture_id] = read_typetree(original_nodes[texture_id],
    EndianBinaryReader(raw_texture, endian='<'), byte_size=len(raw_texture), assetsfile=a)
assert trees[texture_id]['m_StreamData']['path'] == ''
sprite_template = a.objects[15162].read_typetree()
sprites = {}
for level, (x, y, w, h) in rects.items():
    tree = copy.deepcopy(sprite_template)
    tree.update(m_Name=f'OfflineMod_Rank_{level}',
        m_Rect=dict(x=0.0, y=0.0, width=float(w), height=float(h)),
        m_Offset=dict(x=0.0, y=0.0), m_Pivot=dict(x=0.5, y=0.5),
        m_PixelsToUnits=187.5, m_IsPolygon=False,
        m_AtlasTags=[], m_SpriteAtlas=ptr(0), m_PhysicsShape=[], m_Bones=[])
    guid = struct.unpack('<4I', uuid.uuid4().bytes)
    tree['m_RenderDataKey'] = ({f'data[{i}]': n for i, n in enumerate(guid)}, 21300000)
    rd = tree['m_RD']
    rd.update(texture=ptr(texture_id), alphaTexture=ptr(0), secondaryTextures=[],
        textureRect=dict(x=float(x), y=float(y), width=float(w), height=float(h)),
        textureRectOffset=dict(x=0.0, y=0.0), atlasRectOffset=dict(x=0.0, y=0.0),
        settingsRaw=2, uvTransform=dict(x=187.5, y=x + w / 2, z=187.5, w=y + h / 2),
        downscaleMultiplier=1.0, m_Bindpose=[])
    hx, hy = w / 375.0, h / 375.0
    verts = [(-hx, -hy, 0, x / 1024, y / 1024),
             (hx, -hy, 0, (x+w) / 1024, y / 1024),
             (hx, hy, 0, (x+w) / 1024, (y+h) / 1024),
             (-hx, hy, 0, x / 1024, (y+h) / 1024)]
    rd['m_SubMeshes'] = [dict(firstByte=0, indexCount=6, topology=0, baseVertex=0,
        firstVertex=0, vertexCount=4, localAABB=dict(m_Center=dict(x=0.0, y=0.0, z=0.0),
        m_Extent=dict(x=f32(hx), y=f32(hy), z=0.0)))]
    rd['m_IndexBuffer'] = list(struct.pack('<6H', 0, 1, 2, 0, 2, 3))
    channels = [dict(stream=0, offset=0, format=0, dimension=0) for _ in rd['m_VertexData']['m_Channels']]
    channels[0].update(dimension=3)
    channels[4].update(offset=12, dimension=2)
    rd['m_VertexData'] = dict(m_VertexCount=4, m_Channels=channels,
        m_DataSize=b''.join(struct.pack('<5f', *vert) for vert in verts))
    sprites[level] = clone(15162, tree)

ui = json.loads((P / 'latest-level99-ui-sale-fix.json').read_text())
icons = {x['id']: x for x in json.loads((P / 'level99-ui-assets.json').read_text()) if len(x['levels']) == 9}
groups = []
changed_expected = set()
for group in ui['ui_groups']:
    icon_id = group['icon_id']
    icon = icons[icon_id]
    image_template = next(x for x in icon['levels'][-1]['components'] if x['type'] == 'MonoBehaviour')
    icon_tree = a.objects[icon_id].read_typetree()
    assert len(icon_tree['levels']) == 99
    assert icon_tree['levels'][:9] == icon['tree']['levels']
    labels = []
    for label in group['labels']:
        level = label['level']
        go_id, rt_id, tmp_id = label['gameobject_id'], label['recttransform_id'], label['text_id']
        go = a.objects[go_id].read_typetree()
        rt = a.objects[rt_id].read_typetree()
        tmp = a.objects[tmp_id].read_typetree()
        assert tmp['m_text'] == str(level) and tmp['m_Enabled'] == 1
        assert rt['m_Children'] == [] and rt['m_Father'] == ptr(group['parent_id'])
        assert icon_tree['levels'][level-1] == ptr(rt_id)
        image_tree = copy.deepcopy(image_template['tree'])
        image_tree.update(m_GameObject=ptr(go_id), m_Sprite=ptr(sprites[level]),
            m_Color=dict(r=1.0, g=1.0, b=1.0, a=1.0), m_RaycastTarget=False,
            m_PreserveAspect=True, m_UseSpriteMesh=False)
        image_id = clone(image_template['id'], image_tree)
        go['m_Name'] = f'LevelArt{level}'
        go['m_Component'].append(dict(component=ptr(image_id)))
        # Leave the previous component disabled to preserve every prior path ID.
        tmp['m_Enabled'] = 0
        tmp['m_text'] = ''
        # Two digits need extra width. The original center, height and hierarchy
        # remain; a fixed-size canvas gives consistent glyph height for 11/99.
        rt['m_SizeDelta'] = dict(x=f32(40.8), y=f32(25.6))
        for pid, tree in [(go_id, go), (rt_id, rt), (tmp_id, tmp)]:
            save(pid, tree)
            changed_expected.add(pid)
        labels.append(dict(level=level, gameobject_id=go_id, recttransform_id=rt_id,
            disabled_text_id=tmp_id, image_id=image_id, sprite_id=sprites[level]))
    groups.append(dict(icon_id=icon_id, parent_id=group['parent_id'], labels=labels))

stage = R / 'staged' / rel
stage.parent.mkdir(parents=True)
stage.write_bytes(a.save())
check = UnityPy.load(str(stage))
ca = next(iter(check.files.values()))
assert set(ca.objects) == ids | set(added) and len(added) == 271
changed = {pid for pid in ids if hashlib.sha256(ca.objects[pid].get_raw_data()).hexdigest() != original_hashes[pid]}
assert changed == changed_expected and len(changed) == 540
for pid, tree in trees.items():
    raw = ca.objects[pid].get_raw_data()
    reread = read_typetree(original_nodes[pid], EndianBinaryReader(raw, endian='<'), byte_size=len(raw), assetsfile=ca)
    if reread != tree:
        def differences(left, right, path=''):
            if isinstance(left, dict) and isinstance(right, dict):
                return sum([differences(left.get(k), right.get(k), path + '/' + str(k)) for k in left.keys() | right.keys()], [])
            if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
                if len(left) != len(right):
                    return [(path, f'length {len(left)}', f'length {len(right)}')]
                return sum([differences(x, y, path + '/' + str(i)) for i, (x, y) in enumerate(zip(left, right))], [])
            return [] if left == right else [(path, repr(left)[:150], repr(right)[:150])]
        raise AssertionError(('Serialization roundtrip', pid, differences(tree, reread)[:20]))
for level, pid in sprites.items():
    im = ca.objects[pid].read().image.convert('RGBA')
    assert im.size == BADGE_SIZE and im.tobytes() == badges[level].tobytes(), ('Sprite pixels', level)
for group in groups:
    for label in group['labels']:
        go = trees[label['gameobject_id']]
        assert not go['m_IsActive']
        assert [x['component']['m_PathID'] for x in go['m_Component']][-1] == label['image_id']
        assert trees[label['image_id']]['m_GameObject'] == ptr(label['gameobject_id'])
        assert trees[label['image_id']]['m_Sprite'] == ptr(label['sprite_id'])
assert all(sha(p) == h for p, h in expected.items()), 'Live baseline changed while staging'
validation = dict(passed=True, backed_up=True, original_levels_1_to_9_byte_identical=True,
    all_other_original_objects_byte_identical=True, changed_objects=len(changed), added_objects=len(added),
    badge_sprites=90, updated_rank_displays=2, new_image_components=180,
    every_badge_sprite_pixel_roundtrip_exact=True, serialization_roundtrip_equal=True,
    original_99_level_references_unchanged=True, all_native_code_unchanged=True,
    all_gameplay_data_unchanged=True, all_other_mods_preserved=True, in_game_tested=False)
m = dict(run=str(R), game_path=str(G), installed=False, in_game_tested=False,
    previous_manifest=str(Path(previous['run']) / 'manifest.json'),
    files=[dict(relative_path=rel, source=str(G / rel), backup=str(backup), staged=str(stage),
        original_sha256=sha(backup), modified_sha256=sha(stage))],
    preserved_files={p: h for p, h in expected.items() if p != str(G / rel)},
    ui_groups=groups, sprite_ids={str(k): v for k, v in sprites.items()}, texture_id=texture_id,
    original_object_ids=sorted(ids), added_object_ids=added, changed_object_ids=sorted(changed),
    original_object_hashes={str(pid): original_hashes[pid] for pid in ids},
    validation=validation,
    scope='Cosmetic only: levels 10-99 in both existing unit rank displays use spliced exp_LV art. '
        'Ranks 1-9 are untouched. First three glyphs use the red palette; zero is spliced from 8. '
        'Native code and gameplay data are unchanged.')
for path in [P / 'latest-level99-rank-art.json', R / 'manifest.json']:
    path.write_text(json.dumps(m, indent=2), encoding='utf8')
(R / 'asset-validation.json').write_text(json.dumps(validation, indent=2), encoding='utf8')
print(json.dumps(dict(staged=True, run=str(R), validation=validation), indent=2))
