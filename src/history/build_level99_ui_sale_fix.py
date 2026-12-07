"""Preserve current mods; fix unbounded sell lookup and extend two rank widgets."""
from pathlib import Path
from datetime import datetime,timezone
import copy,hashlib,json,shutil,sys,struct
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import UnityPy,pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for block in iter(lambda:f.read(8*1024*1024),b''):h.update(block)
 return h.hexdigest()
prev=json.loads((P/'latest-level99-promote-fix.json').read_text());assert prev['installed']
G=Path(prev['game_path']);expected={f['source']:f['modified_sha256'] for f in prev['files']};expected.update(prev['preserved_files'])
assert all(sha(p)==h for p,h in expected.items()),'Installed baseline changed'
shared=G/'Mechabellum_Data/sharedassets0.assets';expected[str(shared)]=sha(shared)
R=sorted((P/'level99-ui-sale-fix').iterdir())[-1] if '--resume' in sys.argv else P/'level99-ui-sale-fix'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
R.mkdir(parents=True,exist_ok=True);assert not (R/'manifest.json').exists()
files=[]
for rel in ['GameAssembly.dll','Mechabellum_Data/sharedassets0.assets']:
 backup=R/'backup'/rel;backup.parent.mkdir(parents=True,exist_ok=True)
 if not backup.exists():shutil.copyfile(G/rel,backup)
 assert sha(backup)==expected[str(G/rel)]
 files.append(dict(relative_path=rel,source=str(G/rel),backup=str(backup),original_sha256=sha(backup)))
source=Path(files[0]['backup']).read_bytes();b=bytearray(source);pe=pefile.PE(data=source,fast_load=True)
rva=0x1c866f3;end=0x1c8670d;off=pe.get_offset_from_rva(rva)
old=bytes.fromhex('488b8ec00000004885c974214c8b0552971f028bd3e8a3d7f7fe')
assert source[off:off+len(old)]==old and len(old)==end-rva
# Reuse MechExpData.GetUpgradeSupply(single level), whose GetData clamps to the
# final authored cost. The accumulation range and addition remain original.
ks=Ks(KS_ARCH_X86,KS_MODE_64)
new=bytes(ks.asm('mov rcx,rsi; mov edx,ebx; xor r8d,r8d; call 0x1c866a0',addr=rva)[0]);new+=b'\x90'*(len(old)-len(new))
b[off:off+len(old)]=new
assert source[:off]==b[:off] and source[off+len(old):]==b[off+len(old):]
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(b)
edits=[dict(rva=rva,offset=off,before=old.hex(),after=new.hex(),label='Cumulative sell/upgrade supply uses existing bounded single-level lookup')]

v=json.loads((P/'latest-version-port.json').read_text())
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
e=UnityPy.load(str(Path(files[1]['backup'])));a=next(iter(e.files.values()))
e.load_file(str(G/'Mechabellum_Data/globalgamemanagers.assets'))
gen=Gen(a.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(v['files'][0]['backup']).read_bytes(),Path(v['files'][3]['source']).read_bytes());e.typetree_generator=gen
icons=[x for x in json.loads((P/'level99-ui-assets.json').read_text()) if len(x['levels'])==9]
assert [x['id'] for x in icons]==[369675,374942]
template=json.loads((P/'level99-label-template.json').read_text());text_source=a.objects[template['id']]
assert text_source.read_typetree()==template['tree']
font=a.objects[template['tree']['m_fontAsset']['m_PathID']].read_typetree()
characters={x['m_Unicode'] for x in font['m_CharacterTable']}
assert set(range(48,58)).issubset(characters),'Font lacks numeric glyphs'
original_ids=set(a.objects);original_hashes={pid:hashlib.sha256(o.get_raw_data()).hexdigest() for pid,o in a.objects.items()}
trees={};nodes={};added=[];groups=[];next_id=max(original_ids)+1
def ptr(pid):return dict(m_FileID=0,m_PathID=pid)
def clone(pid,tree):
 global next_id
 source=a.objects[pid];obj=copy.copy(source);obj.path_id=next_id;next_id+=1
 assert obj.path_id not in a.objects
 a.objects[obj.path_id]=obj;obj.save_typetree(tree)
 trees[obj.path_id]=copy.deepcopy(tree);nodes[obj.path_id]=source._get_typetree_node();added.append(obj.path_id)
 return obj.path_id
for icon in icons:
 obj=a.objects[icon['id']];before=obj.read_typetree();assert before==icon['tree'];tree=copy.deepcopy(before)
 last=icon['levels'][-1];rt=a.objects[last['id']];parent_id=last['tree']['m_Father']['m_PathID'];parent=a.objects[parent_id]
 parent_before=parent.read_typetree();pt=copy.deepcopy(parent_before)
 assert [x['m_PathID'] for x in pt['m_Children']]==[x['m_PathID'] for x in before['levels']]
 renderer=next(x for x in last['components'] if x['type']=='CanvasRenderer');labels=[]
 for level in range(10,100):
  go=copy.deepcopy(last['gameobject']);go['m_Name']=f'LevelText{level}';go['m_IsActive']=False
  # Reserve the GameObject first, then write the three reciprocal components.
  go_id=clone(last['gameobject_id'],go)
  rtt=copy.deepcopy(last['tree']);rtt['m_GameObject']=ptr(go_id);rtt['m_Children']=[]
  rt_id=clone(last['id'],rtt)
  cr=copy.deepcopy(renderer['tree']);cr['m_GameObject']=ptr(go_id);cr_id=clone(renderer['id'],cr)
  text=copy.deepcopy(template['tree']);text.update(m_GameObject=ptr(go_id),m_text=str(level),
   m_RaycastTarget=False,m_isRightToLeft=False,m_isRichText=False,m_isOrthographic=True,
   m_fontColor=dict(r=1.0,g=struct.unpack('<f',struct.pack('<f',0.15))[0],b=struct.unpack('<f',struct.pack('<f',0.05))[0],a=1.0),m_fontColor32=dict(rgba=0xff0d26ff),
   m_fontSize=20.0,m_fontSizeBase=20.0,m_fontSizeMin=16.0,m_fontSizeMax=20.0,
   m_enableAutoSizing=True,m_fontStyle=3,m_HorizontalAlignment=2,m_VerticalAlignment=512,
   m_textAlignment=514,m_enableWordWrapping=False,m_overflowMode=0)
  text_id=clone(template['id'],text)
  go['m_Component']=[dict(component=ptr(x)) for x in [rt_id,cr_id,text_id]]
  a.objects[go_id].save_typetree(go);trees[go_id]=go
  tree['levels'].append(ptr(rt_id));pt['m_Children'].append(ptr(rt_id))
  labels.append(dict(level=level,gameobject_id=go_id,recttransform_id=rt_id,text_id=text_id,canvas_renderer_id=cr_id))
 assert tree['levels'][:9]==before['levels'] and pt['m_Children'][:9]==parent_before['m_Children']
 for old_obj,new_tree in [(obj,tree),(parent,pt)]:
  old_obj.save_typetree(new_tree);trees[old_obj.path_id]=new_tree;nodes[old_obj.path_id]=old_obj._get_typetree_node()
 groups.append(dict(icon_id=icon['id'],parent_id=parent_id,labels=labels))
asset_stage=R/'staged/Mechabellum_Data/sharedassets0.assets';asset_stage.parent.mkdir(parents=True,exist_ok=True)
asset_stage.write_bytes(a.save())
ce=UnityPy.load(str(asset_stage));ca=next(iter(ce.files.values()))
assert set(ca.objects)==original_ids|set(added) and len(added)==720
changed=[pid for pid in original_ids if hashlib.sha256(ca.objects[pid].get_raw_data()).hexdigest()!=original_hashes[pid]]
assert sorted(changed)==[352158,356605,369675,374942],changed
for pid,tree in trees.items():
 raw=ca.objects[pid].get_raw_data()
 assert read_typetree(nodes[pid],EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=ca)==tree,('Roundtrip',pid)
for group in groups:
 for label in group['labels']:
  go=trees[label['gameobject_id']];assert not go['m_IsActive']
  assert trees[label['text_id']]['m_text']==str(label['level'])
  assert trees[label['recttransform_id']]['m_Father']==ptr(group['parent_id'])
  for co in go['m_Component']:assert trees[co['component']['m_PathID']]['m_GameObject']==ptr(label['gameobject_id'])
assert all(sha(p)==h for p,h in expected.items()),'Game files changed while staging'
for f in files:f.update(staged=str(R/'staged'/f['relative_path']),modified_sha256=sha(R/'staged'/f['relative_path']))
validation=dict(passed=True,only_sale_lookup_native_block_changed=True,
 existing_asset_objects_changed=sorted(changed),added_objects=len(added),new_numeric_labels=180,
 unit_level_widgets_extended=2,unchanged_three_entry_widgets=69,original_nine_entries_exact=True,
 all_other_original_asset_bytes_preserved=True,all_new_object_references_verified=True,
 numeric_font_glyphs_verified=True,serialization_roundtrip_equal=True,backups_verified=True,
 game_files_unchanged=True,in_game_tested=False)
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,
 previous_manifest=str(Path(prev['run'])/'manifest.json'),files=files,
 preserved_files={p:h for p,h in expected.items() if p not in [f['source'] for f in files]},
 edits=edits,ui_groups=groups,validation=validation,
 confirmed_exception='MechExpData.GetUpgradeSupply(begin,end) directly indexes nine-entry upgradeSupplys; GetSellSupply triggers it during OnEnterDeploy UI refresh.')
for p in [R/'manifest.json',P/'latest-level99-ui-sale-fix.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
(R/'ui-trees.json').write_text(json.dumps(trees),encoding='utf8')
(R/'asset-validation.json').write_text(json.dumps(validation,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),validation=validation),indent=2))
