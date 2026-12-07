"""Use native reroll bonuses with the existing Survival generator; fix Sturm's HUD icon."""
from pathlib import Path
from datetime import datetime,timezone
import json,sys,hashlib,struct,copy,shutil,re
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,UnityPy
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
S=json.loads((P/'latest-sturm.json').read_text());V=json.loads((P/'latest-version-port.json').read_text());assert S['installed']
G=Path(S['game_path']);PORT=Path(V['run']);prior=json.loads((P/'latest-solo-survival-rerolls.json').read_text(encoding='utf-8-sig'))
mapping=json.loads((PORT/'native-port-report.json').read_text());addresses={int(k):v for k,v in mapping['address_map'].items()}
delta=mapping['custom_rva_delta'];oldcustom=0x472b000;oldend=0x5180000;BASE=0x180000000
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
for f in S['files']:assert sha(f['source'])==f['modified_sha256']
for p,h in S['preserved_files'].items():assert sha(p)==h
R=P/'survival-native-reroll-bonuses'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');R.mkdir(parents=True)
files=[]
for rel in ['GameAssembly.dll','Mechabellum_Data/level0','Mechabellum_Data/resources.assets']:
 backup=R/'backup'/rel;backup.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(G/rel,backup)
 files.append(dict(relative_path=rel,source=str(G/rel),backup=str(backup),original_sha256=sha(backup)))
def addr(n):
 if oldcustom<=n<oldend:return n+delta
 assert n in addresses,('Missing verified address',hex(n))
 return addresses[n]
def translate(asm):
 def replace(m):
  n=int(m[0],0)
  if BASE<=n<BASE+oldend:return str(BASE+addr(n-BASE))
  if 0x100000<=n<oldend:return str(addr(n))
  return m[0]
 return re.sub(r'(?<![A-Za-z_0-9])(?:0x[0-9a-fA-F]+|[0-9]+)(?![A-Za-z_0-9])',replace,asm)
source=Path(files[0]['backup']).read_bytes();pe=pefile.PE(data=source);ks=Ks(KS_ARCH_X86,KS_MODE_64)
new=bytearray(source);allowed=set();d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
runtime=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));functions={};changes=[]
max_rva=addr(prior['functions']['max_wrap']['rva']);max_original=addr(prior['original_trampolines']['max_wrap'])
call_max=f'lea rax,[r15+{max_rva}]; call rax;'
for name in ['max_wrap','can_wrap','dispatch','clicked','update']:
 old=prior['functions'][name];rva=addr(old['rva']);asm=translate(old['asm'])
 previous=bytes(ks.asm(asm,addr=BASE+rva)[0]);assert pe.get_data(rva,len(previous))==previous,('Existing helper differs from recipe',name)
 if name=='max_wrap':
  needle='mov eax,1000;';replacement=f'mov rcx,rbx; mov rdx,rsi; lea rax,[r15+{max_original}]; call rax; add eax,1000;'
 elif name=='can_wrap':
  needle='cmp dword ptr [rbx+0x30],1000;';replacement=f'mov rcx,rbx; xor edx,edx; {call_max} cmp dword ptr [rbx+0x30],eax;'
 elif name in ['dispatch','clicked']:
  needle='cmp dword ptr [r12+0x30],1000;';replacement=f'mov rcx,r12; xor edx,edx; {call_max} cmp dword ptr [r12+0x30],eax;'
 else:
  needle='mov ebp,1000;';replacement=f'mov rcx,r12; xor edx,edx; {call_max} mov ebp,eax;'
 assert asm.count(needle)==1,(name,needle);asm=asm.replace(needle,replacement)
 code=bytes(ks.asm(asm,addr=BASE+rva)[0]);assert len(code)<0x600
 off=pe.get_offset_from_rva(rva);span=max(len(previous),len(code));assert source[off+len(previous):off+span]==bytes(span-len(previous))
 new[off:off+span]=code+bytes(span-len(code));allowed.update(range(off,off+span))
 ri=next(j for j,x in enumerate(runtime) if x[0]==rva);assert runtime[ri][1]==rva+len(previous)
 endoff=pe.get_offset_from_rva(d.VirtualAddress)+12*ri+4;struct.pack_into('<I',new,endoff,rva+len(code));allowed.update(range(endoff,endoff+4))
 functions[name]=dict(rva=rva,bytes=len(code),asm=asm);changes.append(dict(name=name,rva=rva,old_bytes=len(previous),new_bytes=len(code)))
assert len(source)==len(new) and all(a==b or j in allowed for j,(a,b) in enumerate(zip(source,new)))
stage=R/'staged/GameAssembly.dll';stage.parent.mkdir(parents=True);stage.write_bytes(new)

class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
env=UnityPy.load(str(G/'Mechabellum_Data/level0'));asset=next(x.assets_file for x in env.objects if x.assets_file.name=='level0')
gen=Gen(asset.unity_version,generator='AssetStudio');gen.load_il2cpp(Path(V['files'][0]['backup']).read_bytes(),Path(V['files'][3]['source']).read_bytes());env.typetree_generator=gen
obj=asset.objects[168];node=obj._get_typetree_node();before=obj.read_typetree();assert before==json.loads((Path(S['run'])/'config-after.json').read_text())
after=copy.deepcopy(before);sturm=next(x for x in after['officerDatas'] if x['id']==20090);assert sturm['iconName']=='005';sturm['iconName']='O_005_SBUI'
template=next(x for x in before['tdOfficerDatas'] if x['id']==13100);card=copy.deepcopy(template);CARD=13190
assert not any(x.get('id')==CARD for table in before.values() if isinstance(table,list) for x in table if isinstance(x,dict))
card.update(id=CARD,limitedScene=[2],earliestRound=0,latestRound=0);assert card['scope']==1 and card['canRepeated'] and card['effectType']==12 and card['effectValues']==[1]
after['tdOfficerDatas'].append(card)
raw={pid:o.get_raw_data() for pid,o in asset.objects.items()};obj.save_typetree(after);level=R/'staged/Mechabellum_Data/level0';level.parent.mkdir();level.write_bytes(asset.save())
ce=UnityPy.load(str(level));ca=next(iter(ce.files.values()));assert set(ca.objects)==set(raw) and [pid for pid,o in ca.objects.items() if o.get_raw_data()!=raw[pid]]==[168]
b=ca.objects[168].get_raw_data();assert read_typetree(node,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=ca)==after
restored=copy.deepcopy(after);next(x for x in restored['officerDatas'] if x['id']==20090)['iconName']='005';restored['tdOfficerDatas'].pop();assert restored==before
loc=UnityPy.load(str(G/'Mechabellum_Data/resources.assets'));loc.typetree_generator=gen;lo=next(x for x in loc.objects if x.path_id==2033 and x.assets_file.name=='resources.assets');ln=lo._get_typetree_node();oldloc=lo.read_typetree();newloc=copy.deepcopy(oldloc);terms={x['Term']:x for x in oldloc['mSource']['mTerms']}
for field in ['name','description']:
 key=f'ConfigData/TDOfficerData/{field}_{CARD}';assert key not in terms
 row=copy.deepcopy(terms[f'ConfigData/TDOfficerData/{field}_13100']);row['Term']=key;newloc['mSource']['mTerms'].append(row)
la=lo.assets_file;lraw={pid:o.get_raw_data() for pid,o in la.objects.items()};lo.save_typetree(newloc);lstage=R/'staged/Mechabellum_Data/resources.assets';lstage.write_bytes(la.save());le=UnityPy.load(str(lstage));lc=next(iter(le.files.values()))
assert set(lc.objects)==set(lraw) and [pid for pid,o in lc.objects.items() if o.get_raw_data()!=lraw[pid]]==[2033]
b=lc.objects[2033].get_raw_data();assert read_typetree(ln,EndianBinaryReader(b,endian='<'),byte_size=len(b),assetsfile=lc)==newloc
assert newloc['mSource']['mTerms'][:-2]==oldloc['mSource']['mTerms']
for f in files:
 f['staged']=str(R/'staged'/f['relative_path']);f['modified_sha256']=sha(f['staged']);assert sha(f['source'])==f['original_sha256']
preserved={str(G/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat'):sha(G/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat'),str(P.parent/'Mechabellum-Reinforcement-Items-Updated.csv'):sha(P.parent/'Mechabellum-Reinforcement-Items-Updated.csv')}
m=dict(run=str(R),game_path=str(G),installed=False,in_game_tested=False,steam_build=V['steam_build'],files=files,preserved_files=preserved,
 previous_sturm_manifest=str(Path(S['run'])/'manifest.json'),base_refresh_count=1000,native_max_original_rva=max_original,functions=functions,native_changes=changes,
 new_card=dict(id=CARD,original_id=13100,name='Call for Reinforcements',effect='+1 reinforcement reroll per round',repeatable=True,scope='Solo Survival, all rounds',original_expedition_definition_unchanged=True),
 portrait_fix=dict(officer_id=20090,field='iconName',before='005',after='O_005_SBUI'),
 behavior='Use the original native maxRefreshCount + DataSet bonus calculation, plus a 1000 Survival base, in UI, validation and generation guards. Keep the existing Survival generator and all edited pools.',
 validation=dict(existing_helper_recipes_verified=True,only_five_helpers_and_runtime_ends_changed=True,asset_roundtrip_equal=True,
 only_sturm_icon_and_one_td_card_added=True,expedition_original_card_unchanged=True,other_asset_objects_byte_identical=True,existing_localizations_preserved=True))
(R/'config-after.json').write_text(json.dumps(after),encoding='utf8')
for f in [R/'manifest.json',P/'latest-native-reroll-bonuses.json']:f.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(run=str(R),native_changes=changes,card=m['new_card'],portrait_fix=m['portrait_fix'],validation=m['validation']),indent=2))
