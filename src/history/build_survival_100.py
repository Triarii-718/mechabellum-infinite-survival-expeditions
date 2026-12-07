"""Back up and stage 100 Survival rounds plus removal-call suppression."""
from pathlib import Path
from datetime import datetime,timezone
import copy,hashlib,json,re,struct,sys,html
OUT=Path(__file__).resolve().parent;sys.path.insert(0,str(OUT/'python-libs'))
import UnityPy,pefile,capstone
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator
from UnityPy.helpers.TypeTreeHelper import read_typetree
from UnityPy.streams import EndianBinaryReader
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
def sha(data):return hashlib.sha256(data).hexdigest()
inputs={'GameAssembly.dll':'1e6acc8521b24c79d8757c1cd8b81c09ba63994d90c1c91b7728d204e70dcf46',
        'Mechabellum_Data/level0':'d5be96a9c445c78d8917b7faec7e0dbd25fab46908d46e99db398a0f26ca6842'}
source={rel:(ROOT/rel).read_bytes() for rel in inputs}
for rel,value in inputs.items():assert sha(source[rel])==value,f'Unexpected current build: {rel}'
run=OUT/'survival-100-rounds'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
for rel,data in source.items():
    backup=run/'backup'/rel;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(data)
    assert backup.read_bytes()==data
print('BACKUP',run/'backup',flush=True)

class LocalGenerator(TypeTreeGenerator):
    def get_nodes(self,assembly,fullname):
        nodes=super().get_nodes(assembly.removesuffix('.dll'),fullname)
        for node in nodes:
            if node.m_Name=='m_Enabled' and node.m_Level==1:node.m_MetaFlag|=0x4000
        return nodes
env=UnityPy.load(str(ROOT/'Mechabellum_Data/level0'))
target=next(x for x in env.objects if x.path_id==168 and x.assets_file.name=='level0');asset=target.assets_file
raw_before={pid:obj.get_raw_data() for pid,obj in asset.objects.items()}
generator=LocalGenerator(asset.unity_version,generator='AssetStudio')
generator.load_il2cpp((ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes(),
    (ROOT/'Mechabellum_Data/il2cpp_data/Metadata/global-metadata.dat').read_bytes())
env.typetree_generator=generator
original_tree=target.read_typetree();tree=copy.deepcopy(original_tree)
assert len(tree['surviveDatas'])==108 and len(tree['surviveDifficultySettings'])==8
all_rules=[];summaries=[];adjustments=[]
for difficulty in range(1,9):
    rows=sorted([x for x in original_tree['surviveDatas'] if x['difficulty']==difficulty],key=lambda x:x['roundCount'])
    assert [x['roundCount'] for x in rows]==list(range(1,len(rows)+1))
    final=rows[-1];old_end=final['roundCount'];increment=((final['upgradeSupply']+199)//200)*10
    last_budget=0
    for round_no in range(1,101):
        rule=copy.deepcopy(rows[round_no-1] if round_no<=old_end else final)
        rule['id']=difficulty*1000+round_no;rule['roundCount']=round_no
        if round_no<=old_end:
            budget=max(rule['upgradeSupply'],last_budget+10)
            if budget!=rule['upgradeSupply']:adjustments.append(dict(difficulty=difficulty,round=round_no,before=rule['upgradeSupply'],after=budget))
        else:budget=final['upgradeSupply']+(round_no-old_end)*increment
        assert last_budget<budget<2**31
        rule['upgradeSupply']=budget;last_budget=budget
        if round_no>old_end:
            for key in final:
                if key not in ['id','roundCount','upgradeSupply']:assert rule[key]==final[key]
        all_rules.append(rule)
    setting=next(x for x in tree['surviveDifficultySettings'] if x['difficulty']==difficulty)
    assert setting['maxRound']==old_end
    setting['maxRound']=100
    # Update the authored round count in the source description where present.
    setting['description']=re.sub(r'(?<=共)\d+(?=回合)','100',setting['description'])
    money=re.search(r'money>(\d+)&&money<(\d+)',final['condition']);assert money
    summaries.append(dict(difficulty=difficulty,original_rounds=old_end,original_final_budget=final['upgradeSupply'],
        added_round_increment=increment,round_100_budget=last_budget,
        late_base_value_min=int(money.group(1))+1,late_base_value_max=int(money.group(2))-1,
        condition=final['condition'],lineupID=final['lineupID']))
tree['surviveDatas']=all_rules
assert len({x['id'] for x in all_rules})==800
for d in range(1,9):assert [x['roundCount'] for x in all_rules if x['difficulty']==d]==list(range(1,101))
target.save_typetree(tree);level_bytes=asset.save()
stage_level=run/'staged/Mechabellum_Data/level0';stage_level.parent.mkdir(parents=True,exist_ok=True);stage_level.write_bytes(level_bytes)
check_env=UnityPy.load(str(stage_level));check=next(x for x in check_env.objects if x.path_id==168 and x.assets_file.name=='level0')
assert set(check.assets_file.objects)==set(raw_before)
changed_objects=[pid for pid,obj in check.assets_file.objects.items() if obj.get_raw_data()!=raw_before[pid]]
assert changed_objects==[168]
node=generator.get_nodes_up('GRCore','GameRiver.ConfigDataContainer');raw=check.get_raw_data()
decoded=read_typetree(node,EndianBinaryReader(raw,endian='<'),byte_size=len(raw),assetsfile=check.assets_file)
assert decoded==tree
unrelated=copy.deepcopy(decoded)
for key in ['surviveDatas','surviveDifficultySettings']:unrelated[key]=original_tree[key]
assert unrelated==original_tree,'Unrelated configuration changed'

dll=bytearray(source['GameAssembly.dll']);pe=pefile.PE(data=bytes(dll),fast_load=True)
removal_rva=0x1ca1e0c;removal_offset=pe.get_offset_from_rva(removal_rva)
assert bytes(dll[removal_offset:removal_offset+5]).hex()=='e8bf040200'
assert removal_rva+5+struct.unpack_from('<i',dll,removal_offset+1)[0]==0x1cc22d0
dll[removal_offset:removal_offset+5]=b'\x90'*5
assert bytes(dll[:removal_offset])==source['GameAssembly.dll'][:removal_offset]
assert bytes(dll[removal_offset+5:])==source['GameAssembly.dll'][removal_offset+5:]
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
instructions=list(cs.disasm(bytes(dll[removal_offset:removal_offset+5]),removal_rva))
assert len(instructions)==5 and all(x.mnemonic=='nop' for x in instructions)
stage_dll=run/'staged/GameAssembly.dll';stage_dll.write_bytes(dll)
manifest=dict(run=str(run),game_path=str(ROOT),installed=False,in_game_tested=False,
    files=[dict(relative_path=rel,source=str(ROOT/rel),backup=str(run/'backup'/rel),staged=str(run/'staged'/rel),
                original_sha256=inputs[rel],modified_sha256=sha((run/'staged'/rel).read_bytes())) for rel in inputs],
    summary=summaries,normalized_stock_budgets=adjustments,
    selection_policy='Original wave rules retained; added rounds clone the final existing rule including named layouts and bounded base-value condition.',
    budget_policy='Original rounds increase by at least 10; added rounds add 5% of the original final budget, rounded up to 10, per extra round.',
    pool_policy='Only the call to SurviveLevelDatas.Remove in PrepareLevelData is replaced with five NOP instructions.',
    removal_rva=hex(removal_rva),removal_file_offset=hex(removal_offset),
    validation='800 unique difficulty/round definitions; all caps 100; strict budget growth; only survival tables and five DLL bytes changed.')
(run/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=True,indent=2),encoding='utf8')
(OUT/'latest-survival-100.json').write_text(json.dumps(manifest,ensure_ascii=True,indent=2),encoding='utf8')
budgets={d:{x['roundCount']:x['upgradeSupply'] for x in all_rules if x['difficulty']==d} for d in range(1,9)}
table_rows=[dict(round=r,**{f'D{d}':budgets[d][r] for d in range(1,9)}) for r in range(1,101)]
(run/'budget-table.json').write_text(json.dumps(table_rows,indent=2),encoding='utf8')
lines=['| Round | D1 | D2 | D3 | D4 | D5 | D6 | D7 | D8 |','|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
for r in range(1,101):lines.append('| '+str(r)+' | '+' | '.join(f'{budgets[d][r]:,}' for d in range(1,9))+' |')
(run/'budget-table.txt').write_text('\n'.join(lines),encoding='utf8')
OUT.joinpath('survival-100-budget-table.txt').write_text('\n'.join(lines),encoding='utf8')
head='<tr><th>Round</th>'+''.join(f'<th>D{d}</th>' for d in range(1,9))+'</tr>'
body=''.join('<tr><th>'+str(r)+'</th>'+''.join(f'<td>{budgets[d][r]:,}</td>' for d in range(1,9))+'</tr>' for r in range(1,101))
summary_rows=''.join('<tr>'+''.join(f'<td>{value}</td>' for value in [s['difficulty'],s['original_rounds'],f"{s['added_round_increment']:,}",f"{s['late_base_value_min']:,}–{s['late_base_value_max']:,}",f"{s['round_100_budget']:,}"])+'</tr>' for s in summaries)
report='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Mechabellum Survival: 100 rounds</title>
<style>body{font:16px system-ui;margin:2rem;color:#182431;background:#f4f6f8}main{max-width:1100px;margin:auto}h1{margin-bottom:.5rem}p{line-height:1.6}.scroll{overflow:auto;max-height:75vh;background:white;border:1px solid #ccd4dd;border-radius:8px}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}th,td{padding:9px 12px;text-align:right;white-space:nowrap;border-bottom:1px solid #e4e8ed}thead th{position:sticky;top:0;background:#213b53;color:white}tbody th{position:sticky;left:0;background:#eaf0f5}tbody tr:nth-child(even){background:#f6f8fa}.summary{margin:1rem 0 2rem;background:white}caption{text-align:left;font-weight:600;padding:12px}</style>
<main><h1>Survival: 100 rounds, every difficulty</h1><p>D1–D8 are the eight difficulties in ascending order. Values below are the <code>upgradeSupply</code> settings used after loading a formation, not required base-formation values or guaranteed final army costs.</p>
<p>Original wave selection rules are retained. Added rounds reuse each difficulty’s final rule and named layouts. The configured base-value range stays bounded. Original budget dips are raised to the preceding budget plus 10. After the original final round, each round adds 5% of that final budget, rounded up to the nearest 10. Selected formations are no longer removed from the run’s pool.</p>
<p>Unit-level caps still apply: a larger budget can stop increasing actual enemy strength once available upgrades are exhausted. In-game verification of the 100-round variant is pending.</p>
<table class="summary"><caption>Extension settings</caption><thead><tr><th>Difficulty</th><th>Original last round</th><th>Added per extra round</th><th>Late base-value range</th><th>Round 100 budget</th></tr></thead><tbody>'''+summary_rows+'''</tbody></table>
<div class="scroll"><table><caption>Upgrade budgets for all 100 rounds</caption><thead>'''+head+'''</thead><tbody>'''+body+'''</tbody></table></div></main></html>'''
report_path=Path(r'<WORKSPACE>/Mechabellum-Survival-100-Rounds.html');report_path.write_text(report,encoding='utf8')
for rel,data in source.items():assert (ROOT/rel).read_bytes()==data,'Installation changed during build'
print(json.dumps({k:v for k,v in manifest.items() if k not in ['normalized_stock_budgets','summary']},indent=2),flush=True)
print('Normalized stock budget dips:',len(adjustments),'; added records:',800-108,flush=True)
print('REPORT',report_path,flush=True)
