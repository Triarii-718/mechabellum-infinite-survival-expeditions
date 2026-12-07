"""Execute patched draw, native first-pass filter/picker, and stock fallback flow.

Managed ownership/pool enumeration and collection operations are fixtures.
The native FirstRand stack frame, ownership/round branches, count/pick loop,
new wrappers and GenerateUnitReinforceItems composition branch actually run.
"""
from pathlib import Path
import sys,json,struct,hashlib,random,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((OUT/'latest-equal-type-first-survival-unit-drop.json').read_text())
b=Path(m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b,fast_load=True)
BASE=0x1a0000000
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(0x100000,0x1000000);u.mem_map(0x3000000,0x10000);u.mem_map(0x4000000,0x1000)
SELF,MATCH,INFO,OWNED,EXCLUDED,RNG,METHOD,DELEGATE=range(0x100000,0x108000,0x1000)
STACK=0x3008000;END=0x4000000
def q(at,v):u.mem_write(at,struct.pack('<Q',v))
def i(at,v):u.mem_write(at,struct.pack('<i',v))
def rq(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
def ri(at):return struct.unpack('<i',u.mem_read(at,4))[0]
def r(reg):return u.reg_read(reg)
def ret(v=0):
    u.reg_write(UC_X86_REG_RAX,v);sp=r(UC_X86_REG_RSP)
    u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
q(SELF+0x10,MATCH);q(MATCH+0x30,INFO);q(MATCH+0x38,RNG)
q(BASE+m['add_range_method_rva'],METHOD)
owned=set();excluded=set();pool=[];cards={};ctx=None;calls=[];rng=random.Random(0)
alloc_next=0x200000
forced_draws=[]; rng_calls=[]
def new_list(values):
    global alloc_next
    p=alloc_next;alloc_next+=0x1000
    assert alloc_next<0x1000000
    q(p+0x10,p+0x100);i(p+0x18,len(values));q(p+0x118,256)
    for j,value in enumerate(values):u.mem_write(p+0x120+12*j,struct.pack('<iii',*value))
    return p
def values(p):return [struct.unpack('<iii',u.mem_read(rq(p+0x10)+0x20+12*j,12)) for j in range(ri(p+0x18))]
def write_values(p,vs):
    i(p+0x18,len(vs))
    for j,v in enumerate(vs):u.mem_write(rq(p+0x10)+0x20+12*j,struct.pack('<iii',*v))
def next_candidate():
    ctx['index']+=1
    if ctx['index']>=len(pool):
        candidates=new_list(ctx['eligible']);output=new_list([])
        u.reg_write(UC_X86_REG_RDI,candidates);u.reg_write(UC_X86_REG_R14,output)
        u.reg_write(UC_X86_REG_RSI,DELEGATE)
        # Use the original sort, min-count calculation, random picker and
        # same-type removal loop, then its complete original epilogue.
        u.reg_write(UC_X86_REG_RIP,BASE+0x1d2e121)
    else:
        card=pool[ctx['index']]
        u.reg_write(UC_X86_REG_R15,card['unit'])
        u.reg_write(UC_X86_REG_R12,card['ptr'])
        u.reg_write(UC_X86_REG_RIP,BASE+0x1d2df54)
def hook(uc,addr,size,user):
    global ctx
    rva=addr-BASE
    if rva==0x1d2d958:
        sp=r(UC_X86_REG_RSP)
        requested=ri(sp+0x128);caller=rq(sp+0x108)
        inverted=caller==BASE+m['owned_return_rva']
        ctx=dict(index=-1,eligible=[],requested=requested,owned=inverted)
        calls.append((inverted,requested))
        assert rq(sp+0x120)==EXCLUDED
        u.reg_write(UC_X86_REG_RSI,OWNED)
        next_candidate()
    elif rva==0x144b920:
        collection=r(UC_X86_REG_RCX);unit=r(UC_X86_REG_EDX)
        assert collection in [OWNED,EXCLUDED]
        ret(int(unit in (owned if collection==OWNED else excluded)))
    elif rva==0x1c61330:
        ret(cards[r(UC_X86_REG_RCX)]['round'])
    elif rva==0x1d2dfb9:
        card=pool[ctx['index']]
        ctx['eligible'].append((card['id'],0,card['unit']))
        next_candidate()
    elif rva==0x1d2deb0:next_candidate()
    elif rva==0xbe15d0:
        p=r(UC_X86_REG_RCX);write_values(p,sorted(values(p),key=lambda x:x[0]));ret()
    elif rva==0x1efaf20:
        assert r(UC_X86_REG_RCX)==RNG
        low=r(UC_X86_REG_EDX);high=r(UC_X86_REG_R8D)
        assert low<high,'Native draw attempted an empty candidate range'
        rng_calls.append((low,high))
        assert (r(UC_X86_REG_RSP)&15)==8
        chosen=forced_draws.pop(0) if forced_draws else rng.randrange(low,high)
        assert low<=chosen<high
        ret(chosen)
    elif rva==0xbe6c30:
        dst=r(UC_X86_REG_RCX);p=r(UC_X86_REG_RDX);j=r(UC_X86_REG_R8D)
        vs=values(p);assert j<len(vs)
        u.mem_write(dst,struct.pack('<iii',*vs[j]));ret(dst)
    elif rva==0xbd1bc0:
        p=r(UC_X86_REG_RCX);vs=values(p);del vs[r(UC_X86_REG_EDX)];write_values(p,vs);ret()
    elif rva==0xbdd850:
        dst=r(UC_X86_REG_RCX);p=r(UC_X86_REG_RDX)
        q(dst,p);i(dst+8,0);u.mem_write(dst+0x10,bytes(12));ret(dst)
    elif rva==0x1292170:
        e=r(UC_X86_REG_RCX);p=rq(e);j=ri(e+8);vs=values(p)
        if j<len(vs):
            u.mem_write(e+0x10,struct.pack('<iii',*vs[j]));i(e+8,j+1);ret(1)
        else:ret(0)
    elif rva==0x1448660:
        assert r(UC_X86_REG_RCX)==EXCLUDED
        excluded.add(r(UC_X86_REG_EDX));ret(1)
    elif rva==0x1d2e340:
        # The unchanged fallback receives the native caller's exclusion set.
        assert r(UC_X86_REG_RCX)==SELF and r(UC_X86_REG_R8)==EXCLUDED
        round_no=r(UC_X86_REG_EDX);count=r(UC_X86_REG_R9D)
        available=[c for c in pool if c['round']==round_no and c['unit'] not in excluded]
        # Model a valid existing fallback; its economy-ranking routine is not
        # patched. Distinct types and the current round are preserved.
        result=[];seen=set()
        for card in available:
            if card['unit'] not in seen:
                result.append((card['id'],0,card['unit']));seen.add(card['unit'])
                if len(result)==count:break
        ret(new_list(result))
    elif rva==0x1535e80:
        assert r(UC_X86_REG_R8)==METHOD
        p=r(UC_X86_REG_RCX);other=r(UC_X86_REG_RDX)
        write_values(p,values(p)+values(other));ret()
    elif rva==0x3a4020:ret()
    elif rva in [0x3188f0,0x318980]:raise AssertionError('Unexpected native exception')
u.hook_add(UC_HOOK_CODE,hook)
patched_hook=pe.get_data(0x1d2b506,5)
original_hook=bytes.fromhex(m['first_slot_hooks'][0]['stolen'])
def offer(fielded,candidates,*,game=3,match=0,round_no=17,count=4,exclusions=(),seed=0,patched=True,forced=()):
    global owned,excluded,pool,cards,rng,calls,alloc_next,forced_draws,rng_calls
    alloc_next=0x200000;forced_draws=list(forced);rng_calls=[]
    owned=set(fielded);excluded=set(exclusions);rng=random.Random(seed);calls=[]
    pool=[];cards={}
    for j,(ident,unit,active_round) in enumerate(candidates):
        card=dict(id=ident,unit=unit,round=active_round,ptr=0x110000+j*0x100)
        pool.append(card);cards[card['ptr']]=card
    i(INFO+0x58,game);i(INFO+0x5c,match)
    u.mem_write(BASE+0x1d2b506,patched_hook if patched else original_hook)
    u.ctl_remove_cache(BASE+0x1d2b4e0,BASE+0x1d2b640)
    # Enter the original GenerateUnitReinforceItems composition block with its
    # already-initialized parameters/metadata and fielded/exclusion collections.
    i(STACK+0x138,count);i(STACK+0x128,round_no)
    q(STACK+0x120,SELF);q(STACK+0x68,EXCLUDED)
    u.reg_write(UC_X86_REG_RSP,STACK);u.reg_write(UC_X86_REG_R15,SELF)
    u.reg_write(UC_X86_REG_RSI,EXCLUDED);u.reg_write(UC_X86_REG_R14,0)
    u.emu_start(BASE+0x1d2b4e6,BASE+0x1d2b632,count=200000)
    assert r(UC_X86_REG_RSP)==STACK
    result=values(r(UC_X86_REG_R13))
    assert len(result)<=count and len({x[2] for x in result})==len(result)
    assert all(x[2] not in exclusions and cards[next(c['ptr'] for c in pool if c['id']==x[0])]['round']==round_no for x in result)
    return result,calls[:]
pool_fixture=[(100+u,u,17) for u in [13,21,2,3,4,5,6,7]]+[(201,13,17),(202,21,17),(900,9,5)]
owned_choices=set()
for mode in [0,1]:
    for seed in range(20):
        result,history=offer([13,21],pool_fixture,match=mode,seed=seed)
        assert len(result)==4 and result[0][2] in {13,21}
        assert history==[(True,1),(False,3)]
        owned_choices.add(result[0][2])
assert owned_choices=={13,21}
for fielded,exclusions in [([],()),([9],()),([13,21],(13,21))]:
    expected,_=offer(fielded,pool_fixture,exclusions=exclusions,seed=4,patched=False)
    actual,history=offer(fielded,pool_fixture,exclusions=exclusions,seed=4)
    assert actual==expected and history==[(True,1),(False,4)]
for game in [0,1,2,4]:
    expected,_=offer([13,21],pool_fixture,game=game,seed=6,patched=False)
    actual,history=offer([13,21],pool_fixture,game=game,seed=6)
    assert actual==expected and history==[(False,4)]
result,history=offer([13,21,2,3,4,5,6,7],pool_fixture,seed=8)
assert len(result)==4 and result[0][2] in {13,21,2,3,4,5,6,7}
assert history==[(True,1),(False,3)]
for count in [0,1,2,3,4]:
    result,_=offer([13,21],pool_fixture,count=count,seed=1)
    assert len(result)==count
    if count:assert result[0][2] in {13,21}
result,_=offer([13],[(1,13,17),(2,13,17),(3,2,17)],seed=3)
assert len(result)==2 and result[0][2]==13
result,_=offer([13],[],seed=0)
assert not result
# Preserve the rest of first-pass code and its original C++ EH info, the
# fallback routine, and final tuple-to-card conversion after this block.
old=pefile.PE(str(m['files'][0]['backup']),fast_load=True)
for rva,size in [(0x1d2e340,0x11e6),(0x1d2b632,0x450),(0x3bb0ed8,64)]:
    assert old.get_data(rva,size)==pe.get_data(rva,size)

# Unequal package counts, with unit IDs deliberately interleaved in card-ID
# order. Force each possible unit-index and package-index combination so every
# mapping is checked without relying on a statistical pass/fail threshold.
unequal=[(1000+j*3,28,17) for j in range(11)]
unequal += [(1001,4001,17)]
unequal += [(1002+j*3,26,17) for j in range(5)]
unequal += [(900,5203,5),(901,32,17),(902,2001,17)]
expected_types=[28,4001,26]
mapping_cases=0
for unit_index,unit in enumerate(expected_types):
    packages=sorted(c[0] for c in unequal if c[1]==unit and c[2]==17)
    for package_index,ident in enumerate(packages):
        result,history=offer([28,4001,26,5203,2001],unequal,exclusions=[2001],
                             forced=[unit_index,package_index],count=1)
        assert result==[(ident,0,unit)]
        assert rng_calls==[(0,3),(0,len(packages))]
        assert not forced_draws
        assert history==[(True,1)]
        mapping_cases+=1

# Actual installed Hound / Experimental Death Knell package counts. They have
# identical names to Expedition variants but retain their distinct unit IDs.
installed=json.loads((OUT/'current-unit-reinforce-datas.json').read_text())
late_manifest=OUT/'latest-late-experimental-death-knell-drops.json'
extended_rounds=set()
if late_manifest.exists():
    late=json.loads(late_manifest.read_text(encoding='utf-8-sig'))
    if late['installed']:extended_rounds=set(late['added_rounds'])
actual_cases=[]
for round_no in [2,5,8,11,14,17,20,98]:
    definitions=[c for c in installed if c['activeRound']==round_no
                 and set(c['limitedScene'])&{2,3}]
    fixture=[(c['id'],c['unitID'][0],c['activeRound']) for c in definitions]
    eligible=sorted([c for c in fixture if c[1] in [28,4001]])
    distinct=list(dict.fromkeys(c[1] for c in eligible))
    assert len(distinct)==(2 if round_no in {2,5,8}|extended_rounds else 1)
    for unit_index,unit in enumerate(distinct):
        packages=[c for c in eligible if c[1]==unit]
        for package_index,card in enumerate(packages):
            result,history=offer([28,4001],fixture,round_no=round_no,count=4,
                                 forced=[unit_index,package_index])
            assert len(result)==4 and result[0]==(card[0],0,unit)
            assert rng_calls[:2]==[(0,len(distinct)),(0,len(packages))]
            assert history==[(True,1),(False,3)]
    actual_cases.append(dict(round=round_no,eligible_types=distinct,
                             package_counts={str(unit):sum(c[1]==unit for c in eligible) for unit in distinct}))

# Strongly uneven pools still give the unit RNG a range of two, independently
# of the 11-to-1 package imbalance. Also observe both types and packages across
# many ordinary seeded draws through the complete native composition block.
two_types=[(100+j*2,28,17) for j in range(11)]+[(101,4001,17)]
unit_counts=collections.Counter();hound_packages=set()
for seed in range(1000):
    result,history=offer([28,4001],two_types,seed=seed,count=1)
    unit_counts[result[0][2]]+=1
    if result[0][2]==28:hound_packages.add(result[0][0])
    assert rng_calls[0]==(0,2)
    assert rng_calls[1]==(0,11 if result[0][2]==28 else 1)
assert all(400<n<600 for n in unit_counts.values()) and len(unit_counts)==2
assert len(hound_packages)==11

# All original first-slot wrapper/filter bytes remain exactly as installed.
prior=json.loads((OUT/'latest-first-owned-survival-unit-drop.json').read_text(encoding='utf-8-sig'))
for f in prior['functions'].values():
    assert old.get_data(f['rva'],f['bytes'])==pe.get_data(f['rva'],f['bytes'])
for h in prior['hooks']:
    assert old.get_data(h['rva'],5)==pe.get_data(h['rva'],5)
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),
    exact_unit_and_package_mapping_cases=mapping_cases,
    equal_unit_type_random_range_independent_of_package_count=True,
    uniform_package_random_range_within_selected_type=True,
    interleaved_duplicate_types_deduplicated=True,
    actual_installed_round_pools=actual_cases,
    seeded_11_to_1_package_test_draws=1000,
    observed_unit_draws=dict(unit_counts),all_eleven_hound_packages_observed=True,
    first_choice_fielded_when_eligible=True,survival_solo_and_coop=True,
    no_owned_candidate_matches_original_full_offer=True,
    wrong_round_and_exclusions_respected=True,other_modes_match_original=True,
    other_three_use_original_first_pass_and_fallback=True,
    all_units_owned_fills_via_existing_fallback=True,no_duplicate_unit_types=True,
    zero_to_four_requested_slots=True,sparse_and_empty_pools=True,
    previous_first_slot_code_byte_identical=True,
    native_picker_filter_composition_stack_and_epilogue_executed=True,
    original_first_pass_exception_metadata_and_fallback_preserved=True,
    abi_and_aslr_checked=True,ASLR_base=hex(BASE),
    limitations='Managed ownership/pool enumeration, generic collections and the unchanged second-pass draw are mocked. Actual gameplay/rendering requires in-game verification.')
Path(m['run'],'native-validation.json').write_text(json.dumps(report,indent=2),encoding='utf8')
m['validation']['native_tests']=report
for p in [OUT/'latest-equal-type-first-survival-unit-drop.json',Path(m['run'])/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(report,indent=2))
