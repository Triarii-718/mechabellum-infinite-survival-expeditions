"""Stage, but do not install, original budgets plus a shared -30/+40/+20 cycle."""
from pathlib import Path
from datetime import datetime,timezone
from fractions import Fraction
import sys,json,copy,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
REL='Mechabellum_Data/level0'
def sha(b):return hashlib.sha256(b).hexdigest()
source=(ROOT/REL).read_bytes()
assert sha(source)=='43bd295784e4d127d6c957d40c9ab82960230624bde27601ded60ed33c85a398'
preserved={str(p):sha(p.read_bytes()) for p in [ROOT/'GameAssembly.dll',ROOT/'Mechabellum_Data/resources.assets',OUT.parent/'Mechabellum-Reinforcement-Items-Updated.csv']}
assert preserved[str(ROOT/'GameAssembly.dll')]=='fafbe96d4dffdfc7027599576cc0d093321c0ce392ef47f8d2a64c5baca2770e'
stock=json.loads((OUT/'ConfigDataContainer.json').read_text(encoding='utf8'))
prior=json.loads((OUT/'latest-survival-100.json').read_text(encoding='utf-8-sig'))
prior_summary={s['difficulty']:s for s in prior['summary']}
run=OUT/'survival-shared-percentage-proposals'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
backup=run/'backup'/REL;backup.parent.mkdir(parents=True);backup.write_bytes(source)
assert sha(backup.read_bytes())==sha(source)
class Gen(TypeTreeGenerator):
 def get_nodes(self,a,n):
  nodes=super().get_nodes(a.removesuffix('.dll'),n)
  for x in nodes:
   if x.m_Name=='m_Enabled' and x.m_Level==1:x.m_MetaFlag|=0x4000
  return nodes
e=UnityPy.load(str(ROOT/REL));o=next(x for x in e.objects if x.path_id==168 and x.assets_file.name=='level0');asset=o.assets_file
g=Gen(asset.unity_version,generator='AssetStudio')
g.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),(ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes());e.typetree_generator=g
original=o.read_typetree();tree=copy.deepcopy(original)
before_raw={pid:x.get_raw_data() for pid,x in asset.objects.items()}
assert len(tree['surviveDatas'])==800
ratios=[Fraction(7,10),Fraction(7,5),Fraction(6,5)]
series={};ends={};rows=[]
for difficulty in range(1,9):
 authored=sorted([x for x in stock['surviveDatas'] if x['difficulty']==difficulty],key=lambda x:x['roundCount'])
 b={x['roundCount']:x['upgradeSupply'] for x in authored};n=len(authored)
 assert n==prior_summary[difficulty]['original_rounds'] and b[n]==prior_summary[difficulty]['original_final_budget']
 ends[difficulty]=n
 for r in range(n+1,101):b[r]=int(Fraction(b[r-1])*ratios[(r-n-1)%3]+Fraction(1,2))
 assert all(b[x['roundCount']]==x['upgradeSupply'] for x in authored)
 assert all(0<v<2**31 for v in b.values())
 for r in range(n+1,101):
  phase=(r-n-1)%3
  assert (b[r]<b[r-1]) if phase==0 else (b[r]>b[r-1])
  if phase==2:assert b[r]>b[r-3]
 series[difficulty]=b
 for row in tree['surviveDatas']:
  if row['difficulty']==difficulty:row['upgradeSupply']=b[row['roundCount']]
 for r in range(1,101):rows.append(dict(difficulty=difficulty,round=r,upgradeSupply=b[r],source='original' if r<=n else 'proposed'))
assert all(series[d][r]<=series[d+1][r] for r in range(1,101) for d in range(1,8))
# Every current configuration field except the requested upgradeSupply values
# remains identical, including selection conditions, named layouts and all
# reinforcement, tech, health and durability edits.
restored=copy.deepcopy(tree)
for actual,before in zip(restored['surviveDatas'],original['surviveDatas']):actual['upgradeSupply']=before['upgradeSupply']
assert restored==original
assert all(s['maxRound']==100 for s in tree['surviveDifficultySettings'])
o.save_typetree(tree)
stage=run/'staged'/REL;stage.parent.mkdir(parents=True,exist_ok=True);stage.write_bytes(asset.save())
check_e=UnityPy.load(str(stage));check=next(x for x in check_e.objects if x.path_id==168 and x.assets_file.name=='level0')
assert set(check.assets_file.objects)==set(before_raw)
changed=[pid for pid,x in check.assets_file.objects.items() if x.get_raw_data()!=before_raw[pid]];assert changed==[168]
raw=check.get_raw_data()
decoded=read_typetree(g.get_nodes_up('GRCore','GameRiver.ConfigDataContainer'),EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check.assets_file)
assert decoded==tree
assert (ROOT/REL).read_bytes()==source
assert all(sha(Path(p).read_bytes())==h for p,h in preserved.items())
manifest=dict(run=str(run),installed=False,installable=True,in_game_tested=False,
 scope='Survival solo/co-op, all eight difficulties; budgets only',game_path=str(ROOT),
 files=[dict(relative_path=REL,source=str(ROOT/REL),backup=str(backup),staged=str(stage),original_sha256=sha(source),modified_sha256=sha(stage.read_bytes()))],
 preserved_files=preserved,original_last_rounds=ends,cycle_percentages=[-30,40,20],cycle_multipliers=[0.7,1.4,1.2],
 rounding='Nearest whole supply after each proposed round, exact rational arithmetic, half up',
 policy='Keep every authored budget through the original final round; all later rounds use the same pullback/rebound/peak percentages. Current formation-selection rules and every other setting are preserved.',
 validation=dict(all_800_rounds_checked=True,all_108_original_budgets_restored_exactly=True,
  difficulty_order_preserved_every_round=True,signed_int32_range_valid_every_round=True,
  three_round_phase_pattern_valid=True,cycle_peaks_grow=True,only_upgradeSupply_changed=True,
  unrelated_asset_objects_byte_identical=True,unity_roundtrip_equal=True,changed_objects=changed,
  maximum_budget=max(v for b in series.values() for v in b.values())),budgets=rows)
for path in [run/'manifest.json',OUT/'latest-shared-survival-percentage-proposal.json']:path.write_text(json.dumps(manifest,indent=2),encoding='utf8')
lines=['| Wave | D1 budget | D1 change | D8 budget | D8 change |','|---:|---:|---:|---:|---:|']
for r in range(1,31):
 cells=[str(r)]
 for d in [1,8]:
  b=series[d];pct='' if r==1 else f'{float(Fraction(b[r]-b[r-1],b[r-1]))*100:+.2f}%'
  cells.extend([f'{b[r]:,}',pct])
 lines.append('| '+' | '.join(cells)+' |')
(run/'preview-D1-D8-waves-1-30.md').write_text('\n'.join(lines)+'\n',encoding='utf8')
(run/'README.md').write_text('''# Shared Survival budget cycle — staged proposal

NOT INSTALLED. This proposal restores all 108 original authored budgets across eight Survival difficulties, then extends each difficulty from its original final wave through wave 100 using one shared cycle: -30%, +40%, +20%. Budgets round to the nearest whole supply after each new wave. Every three-wave cycle raises its peak by approximately 17.6%.

D1/D2 begin this extension at wave 10; D3/D4 at wave 13; D5/D6 at wave 16; D7/D8 at wave 19. All original budget values remain exact, including the developer-authored pullbacks.

Validated all 800 difficulty/wave combinations: D1 <= D2 <= ... <= D8 on every wave, each budget is a positive signed 32-bit integer, and the new three-wave cycles have a pullback followed by a larger percentage rebound and a smaller percentage increase to a new cycle peak. Unity serialization roundtrip passed. Only upgradeSupply fields change; every current formation rule, named lineup, pool, technology, difficulty setting, health/durability modification and unrelated asset object is preserved. GameAssembly.dll, resources.assets and the edited CSV remain byte-identical.

The backup contains the currently installed level0, including all prior mods and the old monotonic/linear Survival budget progression. To restore it after any future installation, close the game and copy backup/Mechabellum_Data/level0 over the game's Mechabellum_Data/level0. The staged file has not been copied into the game. Gameplay testing remains pending.
''',encoding='utf8')
print(json.dumps({k:manifest[k] for k in ['run','installed','installable','cycle_percentages','original_last_rounds','validation']},indent=2))
