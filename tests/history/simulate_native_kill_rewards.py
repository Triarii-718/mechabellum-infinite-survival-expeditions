from pathlib import Path
P=Path(__file__).resolve().parent
s=(P/'test_kill_xp_99.py').read_text();exec(compile(s[:s.index('allcases=0')],str(P/'test_kill_xp_99.py'),'exec'),globals())
# Actual native provider, config lookup bridge, reward calculation and recipient
# control flow run. Collection/allocation, actor eligibility and fixed-point
# primitive operations use deterministic boundaries with independent expectations.
OBJ=H+0x100000;MECHCLASS=OBJ+0x1000;IFACES=OBJ+0x2000;IFACE=OBJ+0x3000
VICTIM=OBJ+0x4000;VCLASS=OBJ+0x5000;KILLER=OBJ+0x6000;TEAM=OBJ+0x7000
EXP=OBJ+0x8000;MATCH=OBJ+0x9000;COMMON=OBJ+0xa000;STATICS=OBJ+0xb000
SOURCE=OBJ+0xc000;SGROUP=OBJ+0xd000;TARGETGROUP=OBJ+0xe000
DICT=OBJ+0xf000;ASSISTS=OBJ+0x10000;ASSISTARR=OBJ+0x11000;MEMBERS=OBJ+0x12000;MEMBERARR=OBJ+0x13000
ACTORS=[KILLER,OBJ+0x14000,OBJ+0x15000];TEAMS=[TEAM,OBJ+0x16000,OBJ+0x17000]
ACTORLISTS=[MEMBERS,OBJ+0x18000,OBJ+0x19000];ACTORARRS=[MEMBERARR,OBJ+0x1a000,OBJ+0x1b000]
DS=OBJ+0x1c000;SUMMON=OBJ+0x1d000;TRANSLATED=OBJ+0x1e000;FP=1<<32
# Native metadata init is already resolved in game; bind the minimum static fixture.
for r,n in [(0x1dfaf80,96),(0x1c5ab90,80),(0x1d9f3b0,2464),(0x1e0bce0,288),(0x1e0baa0,576),(0x1e0c520,96)]:
 for z in cs.disasm(pe.get_data(r,n),BASE+r):
  for op in z.operands:
   if op.type!=capstone.CS_OP_MEM or op.mem.base!=capstone.x86.X86_REG_RIP:continue
   adr=z.address+z.size+op.mem.disp
   if z.mnemonic=='cmp' and z.op_str.startswith('byte ptr'):u.mem_write(adr,b'\x01')
   elif z.mnemonic=='mov' and op.size==8:q(adr,COMMON)
q(COMMON+0xb8,STATICS);i(COMMON+0xe0,1);q(STATICS,OBJ+0x1f000);q(STATICS+0x50,0);q(STATICS+0x58,0)
q(rip(0x1dfafbd),IFACE);q(OBJ,MECHCLASS);u.mem_write(MECHCLASS+0x12e,struct.pack('<H',1));q(MECHCLASS+0xb0,IFACES);q(IFACES,IFACE);i(IFACES+8,0);q(MECHCLASS+0x158,BASE+0x1c85f60);q(MECHCLASS+0x160,0)
q(VICTIM,VCLASS);q(VCLASS+0x2b8,BASE+0x1dfaf80);q(VCLASS+0x2c0,0);q(VICTIM+0xb0,OBJ)
q(EXP+0x18,MATCH);q(MATCH+0x30,COMMON);q(EXP+0x30,DICT);q(EXP+0x38,ASSISTS);q(EXP+0x40,SUMMON);q(EXP+0x48,TRANSLATED)
q(SOURCE+0x20,SGROUP);q(VICTIM+0x60,SOURCE);q(SGROUP+0x90,1);q(TARGETGROUP+0x90,2)
CONTEXT=OBJ+0x20000;q(CONTEXT+0x20,TARGETGROUP);q(ASSISTS+0x10,ASSISTARR);q(ASSISTARR+0x18,8)
for actor,team,li,arr in zip(ACTORS,TEAMS,ACTORLISTS,ACTORARRS):
 q(team+0x20,li);q(li+0x10,arr);i(li+0x18,1);q(arr+0x18,1);q(arr+0x20,actor);q(actor+0x120,DS);u.mem_write(team+0x6c,b'\x01')
reward_state=dict(assists=False,add_rate=0,reduce_rate=FP,provide=0,credited=[])
def signed(x):return x-(1<<64) if x>=1<<63 else x
def reward_hook(uc,at,size,user):
 rva=at-BASE;cx=reg(UC_X86_REG_RCX);dx=reg(UC_X86_REG_RDX)
 if rva==0x1c308d0:
  assert reg(UC_X86_REG_EDX)==ri(OBJ+0x10);ret(DATA);return
 if rva==0x1dfaf80:reward_state['provide']+=1
 if rva==0x1e0bce0:reward_state['credited'].append((cx,signed(dx)/FP))
 if rva in [0x318510,0x305160,0x3a4020,0x1286fa0,0x1da01f0]:ret();return
 if rva==0x1dfae80:ret(TEAMS[ACTORS.index(cx)]);return
 if rva==0x1eedef0:ret(1);return
 if rva in [0x1ded120,0x1df4b30,0xe18630]:ret(0);return
 if rva==0x88f0:ret(FP);return
 if rva==0x1d975e0:ret(reward_state['add_rate']);return
 if rva==0x1d97640:ret(reward_state['reduce_rate']);return
 if rva==0xbd8700:ret(ACTORS[ACTORLISTS.index(cx)]);return
 if rva==0x1d9eda0:
  if reward_state['assists']:
   i(ASSISTS+0x18,2);q(ASSISTARR+0x20,TEAMS[1]);q(ASSISTARR+0x28,TEAMS[2])
  ret();return
 if rva==0xbcd2d0:
  u.mem_write(cx,bytes(24));q(cx,dx);i(cx+8,0);q(cx+16,0);ret(cx);return
 if rva==0x129b340:
  li=rq(cx);j=ri(cx+8)
  if j<ri(li+0x18):q(cx+16,rq(rq(li+0x10)+0x20+j*8));i(cx+8,j+1);ret(1)
  else:ret(0)
  return
 if rva==0x21db5e0:
  count=reg(UC_X86_REG_R8);start=reg(UC_X86_REG_RDX);u.mem_write(cx+0x20+start*8,bytes(count*8));ret();return
 # FixedMath primitives: exact signed 32.32 operations, not XP-specific rules.
 a=signed(cx);d=signed(dx)
 if rva==0x13f8570:ret(a+d);return
 if rva==0x16b6020:ret((a*d)>>32);return
 if rva==0x1ec7ae0:ret((abs(a)<<32)//abs(d)*(1 if a*d>=0 else -1));return
 if rva==0x1ec2f00:ret(min(a,d));return
 if rva==0x1ec8250:ret(a<d);return
 if rva==0x1ec7e00:ret(a>=d);return
 if rva==0x1ec7b40:ret(a==d);return
u.hook_add(UC_HOOK_CODE,reward_hook)
def init(row):
 u.mem_write(DATA,bytes(0x200));i(DATA+0x10,row['id']);i(OBJ+0x10,row['id']);state['alloc']=H+0x20000
 for j,li in enumerate(LISTS):
  u.mem_write(li,bytes(0x100));arr=H+0x10000+j*0x1000;q(li+0x10,arr);q(arr+0x18,0);q(DATA+0xb0+j*8,li)
 vals=[row['lootExpLv'+str(j)] for j in range(1,10)]+[row['upgradeLv'+str(j)] for j in range(2,10)]+[row['upgradeSupplyLv'+str(j)] for j in range(2,10)]+[row['scoreLv'+str(j)] for j in range(1,10)]
 for j,x in enumerate(vals):i(DATA+0x28+j*4,x)
 run(0x1c86750)
def calculate(level,start=0,cap=100000000,bonus=0,assists=False):
 i(VICTIM+0x128,level-1);reward_state.update(assists=assists,add_rate=int(bonus*FP),reduce_rate=FP,provide=0,credited=[]);i(ASSISTS+0x18,0)
 for team in TEAMS:q(team+0x38,start*FP);q(team+0x40,0);q(team+0x48,FP);q(team+0x50,cap*FP)
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for j,rr in enumerate(NV):u.reg_write(rr,0xabba000+j)
 for rr,val in zip([UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9],[EXP,CONTEXT,KILLER,VICTIM]):u.reg_write(rr,val)
 try:u.emu_start(BASE+0x1d9f3b0,STOP+1,count=1000000)
 except Exception:
  print('Reward simulation failed at',hex(reg(UC_X86_REG_RIP)-BASE));raise
 assert reg(UC_X86_REG_RIP)==STOP and reg(UC_X86_REG_RSP)==SP+8
 assert [reg(rr) for rr in NV]==[0xabba000+j for j in range(8)]
 assert reward_state['provide']==1
 return [signed(rq(team+0x38))/FP for team in TEAMS]
cases=0;examples=[]
for row in rows:
 init(row)
 for level in [1,9,10,23,46,99]:
  reward=row['lootExpLv1']*(2*level-1);actual=calculate(level);assert actual==[reward,0,0],(row['id'],level,actual,reward);cases+=1
  actual=calculate(level,bonus=.5);assert actual==[reward*1.5,0,0];cases+=1
  actual=calculate(level,start=950,cap=1000);assert actual==[min(1000,950+reward),950,950];cases+=1
  actual=calculate(level,assists=True);assert actual==[reward,reward/2,reward/2],(row['id'],level,actual,reward);cases+=1
  if row['id']==3:examples.append(dict(enemy='Vulcan',level=level,base_reward=reward,direct_recipient=reward,two_assist_recipients_each=reward/2,with_50_percent_bonus=reward*1.5,recipient_starting_at_950_with_1000_cap=min(1000,950+reward)))
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),base=hex(BASE),native_reward_scenarios=cases,units=101,levels_tested=[1,9,10,23,46,99],native_functions_executed=['MechExpData.PreProcess','FightMech.GetProvideExp','native interface dispatch','MechData.GetLootExp','MechUtility.GetMechExpData','MechExpData.GetData','ExpSystem.DoCalculateExp','MechTeam.AddExp (both overloads)','MechTeam.IsExpMax'],direct_kills_assists_recipient_bonus_and_storage_caps_verified=True,examples=examples,limitations='CPU emulation, not a running match. Native XP control flow runs; collection operations, eligible actor/group membership, config dictionary query, metadata initialization and exact fixed-point primitives are deterministic mocks. All first-nine data remain unchanged.')
(R/('kill-reward-simulation-aslr.json' if '--aslr' in sys.argv else 'kill-reward-simulation.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
