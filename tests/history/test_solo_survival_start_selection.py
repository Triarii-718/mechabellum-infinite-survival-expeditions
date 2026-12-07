"""Native routing and entry-state tests, with managed/Unity boundaries mocked."""
from pathlib import Path
import sys,json,struct,hashlib,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((OUT/'latest-solo-survival-start-selection.json').read_text())
b=Path(sys.argv[1] if len(sys.argv)>1 else m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b,fast_load=True)
BASE=0x1a0000000
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(0x100000,0x40000);u.mem_map(0x200000,0x10000);u.mem_map(0x300000,0x1000)
MATCH,INFO,ADVANCE,CTRL,CTRLCLASS,INFOCLASS,RANDOM,CLASS,SCRATCH,POOL,DICT,ORIGINAL_OPEN,NORMAL_OPEN,CFG,TROOPS,PROCESS,PROCESSCLASS=range(0x100000,0x111000,0x1000)
END=0x300000;STACK=0x208008
F={n:BASE+v['rva'] for n,v in m['functions'].items()}
def q(at,v):u.mem_write(at,struct.pack('<Q',v))
def i(at,v):u.mem_write(at,struct.pack('<i',v))
def rq(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
def r(reg):return u.reg_read(reg)
def ret(v=0):
    u.reg_write(UC_X86_REG_RAX,v);sp=r(UC_X86_REG_RSP)
    u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
q(MATCH+0x30,INFO);q(MATCH+0x88,CTRL);q(CTRL,CTRLCLASS);q(CTRL+0x10,MATCH)
q(INFO,INFOCLASS);q(INFOCLASS+0x228,BASE+0x3c5520)
q(CTRLCLASS+0x208,BASE+0x3ac210)
q(ADVANCE+0x20,MATCH);q(RANDOM,CLASS);q(RANDOM+0x10,MATCH)
q(PROCESS,PROCESSCLASS);q(PROCESS+0x10,MATCH)
q(PROCESSCLASS+0x1a8,END+0x100);q(PROCESSCLASS+0x1b8,END+0x200);q(PROCESSCLASS+0x188,END+0x300)
original_init_calls=[];normal_init_calls=[];ctor_calls=[];army_calls=[];states=[];barriers=[]
PC,PAP,ACTION,RESULT,OPENING,CHOICE,TEAM,NAME,PLAYERDATA,CANDIDATES,CANDIDATE,OPENING_PLAYERS,PLAYER_OPENING,CHOICE_LIST,ITEM,ITEM_LIST=range(0x112000,0x122000,0x1000)
ENEMY,MAIN_TEAM,ENEMY_TEAM,ENEMY_DATA,MANAGER,REAL_LIST,REAL_ARRAY,HISTORY,ENEMY_CANDIDATE=range(0x122000,0x12b000,0x1000)
q(CTRL+0x40,MAIN_TEAM);q(PC+0x140,MAIN_TEAM);q(ENEMY+0x140,ENEMY_TEAM)
q(CTRLCLASS+0x228,BASE+0x3c5520)
chosen_officers=[];chosen_armies=[];finished=[]
action_test=False
trail=collections.deque(maxlen=35)
def hook(uc,addr,size,user):
    rva=addr-BASE
    trail.append(hex(rva))
    if rva==0x3188f0:raise AssertionError('Unexpected null fixture: '+str(list(trail)))
    if rva==0x3186e0:ret()
    elif rva==0x1d04250:ret()
    elif rva==0xbce6a0:
        dst=r(UC_X86_REG_RCX);lst=r(UC_X86_REG_RDX)
        assert lst==REAL_LIST
        q(dst,lst);i(dst+8,0);q(dst+0x10,0);ret(dst)
    elif rva==0x12975c0:
        e=r(UC_X86_REG_RCX);lst=rq(e);index=struct.unpack('<i',u.mem_read(e+8,4))[0]
        count=struct.unpack('<i',u.mem_read(lst+0x18,4))[0]
        if index<count:
            q(e+0x10,rq(rq(lst+0x10)+0x20+8*index));i(e+8,index+1);ret(1)
        else:ret(0)
    elif rva==0x3a4020:ret()
    elif rva==0x317970:barriers.append((r(UC_X86_REG_RCX),r(UC_X86_REG_RDX)));ret()
    elif rva==0x1d30f35:
        assert r(UC_X86_REG_RCX)==RANDOM
        assert r(UC_X86_REG_RSP)%16==8
        original_init_calls.append(RANDOM)
        for off,p in [(0x20,DICT),(0x30,POOL),(0x38,ORIGINAL_OPEN),(0x40,CFG),(0x48,TROOPS)]:q(RANDOM+off,p)
        ret()
    elif rva==0x2ea530:
        if action_test:ret(ITEM_LIST)
        else:
            assert r(UC_X86_REG_RCX)==CLASS
            q(SCRATCH,CLASS);ret(SCRATCH)
    elif rva==0x1d31b50:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8))==(SCRATCH,MATCH,0)
        ctor_calls.append(SCRATCH)
        q(SCRATCH+0x10,MATCH);q(SCRATCH+0x30,POOL+0x100);q(SCRATCH+0x38,ORIGINAL_OPEN+0x100)
        ret()
    elif rva==0x1d303c0:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(SCRATCH,0)
        assert rq(SCRATCH+0x10)==MATCH and rq(SCRATCH+0x30)!=POOL
        normal_init_calls.append(SCRATCH)
        q(SCRATCH+0x20,DICT+0x100);q(SCRATCH+0x30,POOL+0x100);q(SCRATCH+0x38,NORMAL_OPEN);q(SCRATCH+0x40,CFG+0x100)
        ret()
    elif rva==0x1ca03e0:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(CTRL,0x4444)
        army_calls.append(CTRL);ret(55)
    elif rva==0x94fa70:
        assert r(UC_X86_REG_RCX)==MATCH;ret(ADVANCE)
    elif action_test and rva==0x1bfac70:ret(int(struct.unpack('<i',u.mem_read(PLAYER_OPENING+0x18,4))[0]>=0))
    elif action_test and rva==0x1bfa9f0:ret(CHOICE)
    elif action_test and rva==0x1bf82b0:
        assert r(UC_X86_REG_RCX)==TEAM;ret(NAME)
    elif action_test and rva==0x1bf6ad0:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8))==(ADVANCE,PC,NAME);ret(TEAM)
    elif action_test and rva==0xbd9a70:
        owner=r(UC_X86_REG_RCX)
        assert owner in [CANDIDATES,OPENING_PLAYERS]
        ret((ENEMY_CANDIDATE if r(UC_X86_REG_EDX)==1 else CANDIDATE) if owner==CANDIDATES else PLAYER_OPENING)
    elif action_test and rva==0x15b01a0:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(CHOICE_LIST,CHOICE);ret(0)
    elif action_test and rva==0xbd8880:ret()
    elif action_test and rva==0x1c03860:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(PC,ITEM);chosen_officers.append(ITEM);ret()
    elif action_test and rva==0x1bfab30:ret(0)
    elif action_test and rva==0x1bf8300:ret(0)
    elif action_test and rva==0x1d279e0:ret(0)
    elif action_test and rva==0x1c03e40:
        assert r(UC_X86_REG_RCX)==PC;finished.append(PC);ret()
    elif action_test and rva==0x1bf7810:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8))==(ADVANCE,PC,TEAM)
        chosen_armies.append(TEAM);ret()
    elif addr==END+0x100:ret(1)
    elif addr==END+0x200:ret(2)
    elif addr==END+0x300:
        states.append(r(UC_X86_REG_RDX));ret()
u.hook_add(UC_HOOK_CODE,hook)
nonvolatile=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
def run(address,rcx,rdx=0,r8=0,r9=0):
    for j,reg in enumerate(nonvolatile):u.reg_write(reg,0x888800+j*0x100)
    before=[r(x) for x in nonvolatile]
    q(STACK,END);u.reg_write(UC_X86_REG_RSP,STACK)
    u.reg_write(UC_X86_REG_RCX,rcx);u.reg_write(UC_X86_REG_RDX,rdx)
    u.reg_write(UC_X86_REG_R8,r8);u.reg_write(UC_X86_REG_R9,r9)
    try:u.emu_start(address,END,count=10000)
    except Exception:
        print('Native test fault RIP',hex(r(UC_X86_REG_RIP)-BASE),'RCX',hex(r(UC_X86_REG_RCX)),'RDX',hex(r(UC_X86_REG_RDX)))
        print('Last instructions',list(trail))
        raise
    assert r(UC_X86_REG_RSP)==STACK+8 and [r(x) for x in nonvolatile]==before
    return r(UC_X86_REG_RAX)
def mode(game,match):
    i(INFO+0x58,game);i(INFO+0x5c,match)
    q(CTRLCLASS+0x208,BASE+(0x3ac210 if game==3 else 0x3c5520))
cases=[(3,0,True),(3,1,False),(0,0,False),(1,0,False),(2,0,False),(4,0,False),(3,2,False)]
for game,match,solo in cases:
    mode(game,match)
    assert bool(run(F['solo_match'],MATCH)&0xff)==solo
    # Native original helper retains the Practice flag and disabled co-op flag.
    expected=solo or game!=3
    assert bool(run(BASE+0x1bf73a0,ADVANCE)&0xff)==expected
    assert run(F['player_enabled'],CTRL,PC,0x7777)&0xff
    assert bool(run(F['player_enabled'],CTRL,ENEMY,0x7777)&0xff)==(not solo)
    counts=(len(original_init_calls),len(normal_init_calls),len(army_calls))
    run(BASE+0x1d30f30,RANDOM,0x5555)
    assert len(original_init_calls)==counts[0]+1
    assert len(normal_init_calls)==counts[1]+int(solo)
    assert rq(RANDOM+0x38)==(NORMAL_OPEN if solo else ORIGINAL_OPEN)
    assert [rq(RANDOM+off) for off in [0x20,0x30,0x40,0x48]]==[DICT,POOL,CFG,TROOPS]
    run(F['initial_army'],CTRL,0x4444)
    assert len(army_calls)==counts[2]+int(not solo)
    # Actual core state transition calls the patched helper, then stock virtual
    # state factories. Round 0 enters selection for solo; later rounds deploy.
    for round_no in [0,1,2,98]:
        i(MATCH+0x64,round_no)
        run(BASE+0x1d25570,PROCESS)
        assert states[-1]==(1 if expected and round_no==0 else 2)
assert not run(F['solo_match'],0)
# Actual stock Check/Perform accept a valid solo Survival opening, select its
# army, apply its officer and finish entry. PrepareAdvanceTeam later applies
# that same selected army. Collection lookups/Unity grants are mocked.
action_test=True;mode(3,0)
q(PAP+0x10,MATCH);q(MATCH+0x48,OPENING)
q(PC+0x50,ADVANCE);q(PC+0x138,PLAYERDATA);q(PC+0x168,POOL);q(ADVANCE+0x28,CANDIDATES)
q(CANDIDATE+0x18,0);i(PLAYERDATA+0xf0,0)
q(OPENING+0x18,OPENING_PLAYERS);q(PLAYER_OPENING+0x10,CHOICE_LIST);i(PLAYER_OPENING+0x18,-1)
q(CHOICE+0x10,TEAM);q(CHOICE+0x18,ITEM)
i(ACTION+0x18,0);i(ACTION+0x1c,1234)
i(RESULT,-1);run(BASE+0x1d0eb80,PAP,PC,ACTION,RESULT)
assert struct.unpack('<i',u.mem_read(RESULT,4))[0]==0
run(BASE+0x1d0ec80,PAP,PC,ACTION)
assert rq(CANDIDATE+0x18)==TEAM and chosen_officers==[ITEM] and finished==[PC]
run(BASE+0x1c05300,PC)
assert chosen_armies==[TEAM]
i(RESULT,-1);run(BASE+0x1d0eb80,PAP,PC,ACTION,RESULT)
assert struct.unpack('<i',u.mem_read(RESULT,4))[0]==5
# Reproduce the reported wait with two real player slots: old per-player gate
# leaves the Survival enemy unready even after the human chooses. Execute the
# actual core entry fragment and actual global readiness function, then prove
# the new gate lets the stock FinishDeploy mark the opponent ready.
action_test=False
q(PC+0x138,PLAYERDATA);q(ENEMY+0x138,ENEMY_DATA)
q(PC+0x108,HISTORY);q(ENEMY+0x108,HISTORY)
q(MANAGER+0x20,REAL_LIST);q(REAL_LIST+0x10,REAL_ARRAY);i(REAL_LIST+0x18,2)
q(REAL_ARRAY+0x20,PC);q(REAL_ARRAY+0x28,ENEMY)
gate=0x1cda9bf;stolen=next(x['stolen'] for x in m['hooks'] if x['rva']==gate)
def enter_player(player):
    u.reg_write(UC_X86_REG_RSP,STACK-8);u.reg_write(UC_X86_REG_R14,MATCH);u.reg_write(UC_X86_REG_RAX,player)
    u.emu_start(BASE+0x1cda99f,BASE+0x1cda8c3,count=10000)
def state(data):return struct.unpack('<i',u.mem_read(data+0x110,4))[0]
i(PLAYERDATA+0x110,0);i(ENEMY_DATA+0x110,0)
u.mem_write(BASE+gate,bytes.fromhex(stolen))
u.ctl_remove_cache(BASE+gate-0x40,BASE+gate+0x40)
enter_player(PC);enter_player(ENEMY)
assert state(PLAYERDATA)==state(ENEMY_DATA)==0
run(BASE+0x1c03e40,PC)
assert state(PLAYERDATA)==1 and state(ENEMY_DATA)==0
assert not run(BASE+0x1d17dc0,MANAGER)&0xff
u.mem_write(BASE+gate,pe.get_data(gate,len(bytes.fromhex(stolen))))
u.ctl_remove_cache(BASE+gate-0x40,BASE+gate+0x40)
i(PLAYERDATA+0x110,0);i(ENEMY_DATA+0x110,0)
enter_player(PC);enter_player(ENEMY)
assert state(PLAYERDATA)==0 and state(ENEMY_DATA)==1
assert not run(BASE+0x1d17dc0,MANAGER)&0xff
run(BASE+0x1c03e40,PC)
assert run(BASE+0x1d17dc0,MANAGER)&0xff
# The stock preparation loop must apply only the human's selected army, and the
# stock all-selected predicate must treat the nonparticipating opponent as done.
action_test=True
q(ENEMY+0x50,ADVANCE);i(ENEMY_DATA+0xf0,1);q(ENEMY_CANDIDATE+0x18,0)
assert run(BASE+0x1bf7760,ADVANCE,PC)&0xff
assert run(BASE+0x1bf7760,ADVANCE,ENEMY)&0xff
before_armies=len(chosen_armies)
for player in [ENEMY,PC]:
    u.reg_write(UC_X86_REG_RSP,STACK-8);u.reg_write(UC_X86_REG_RSI,MATCH);u.reg_write(UC_X86_REG_RAX,player)
    u.emu_start(BASE+0x1cdb7ef,BASE+0x1cdb770,count=10000)
assert len(chosen_armies)==before_armies+1
# The selected-army application call, opening pairing code and UI are byte-identical.
old=pefile.PE(str(m['files'][0]['backup']),fast_load=True)
for rva,size in [(0x1c05300,0x80),(0x1bf7810,0x350),(0x1bfb8c0,0x5d0),
                 (0x1aa7e20,0x1a0),(0x1d0ec80,0x200),(0x1d303c0,0xb60)]:
    assert old.get_data(rva,size)==pe.get_data(rva,size)
report=dict(passed=True,mode_cases=len(cases),native_entry_transition_cases=len(states),
    tested_dll_sha256=hashlib.sha256(b).hexdigest(),
    original_survival_init_always_called=True,normal_init_uses_isolated_object=True,
    only_opening_list_copied=True,regular_pool_dictionary_round_config_and_troop_map_preserved=True,
    solo_random_army_grant_suppressed=True,non_solo_grants_unchanged=True,
    stock_pairing_selection_and_army_application_bytes_unchanged=True,
    native_check_perform_and_prepare_army_executed=True,selected_officer_applied=True,
    duplicate_start_selection_rejected=True,
    original_endless_wait_reproduced=True,enemy_marked_ready_by_stock_entry_loop=True,
    human_choice_still_required=True,stock_global_readiness_succeeds_after_human_choice=True,
    opponent_does_not_require_starting_card_or_receive_selected_army=True,
    abi_and_aslr_checked=True,ASLR_base=hex(BASE),
    limitations='Managed generator construction/Init and Unity boundaries mocked; actual generated choices and gameplay require in-game verification.')
Path(m['run'],'native-validation.json').write_text(json.dumps(report,indent=2),encoding='utf8')
m['validation']['native_tests']=report
for p in [OUT/'latest-solo-survival-start-selection.json',Path(m['run'])/'manifest.json']:
    p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(report,indent=2))
