"""Reproduce the level-9 UI failure and execute corrected native paths."""
from pathlib import Path
import hashlib,json,struct,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-level99-promote-fix.json').read_text());R=Path(m['run'])
dll=Path(sys.argv[sys.argv.index('--dll')+1]) if '--dll' in sys.argv else Path(m['files'][0]['staged'])
b=dll.read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase
H=0x100000;STACK=0x300000;STOP=0x400000;SP=STACK+0x8008
CLASS=H+0x100;STATIC=H+0x500;CONFIG=H+0x900;CARD=H+0x1000;DS=H+0x2000;DEF=H+0x3000
EXP=H+0x4000;MAP=H+0x5000;AUX=H+0x6000;PLAYER=H+0x7000;MANAGER=H+0x8000
LIST=H+0x9000;UI=H+0xa000;VTABLE=H+0xb000;TEXT=H+0xc000;ACTION=H+0xe000
ERR=H+0xf000;EVENTS=H+0x10000;CTX=H+0x11000;HISTORY=H+0x12000;GAME=H+0x13000
BUILDER=H+0x14000;BUDGET=H+0x15000;RANDOM=H+0x16000;HELPER=H+0x17000
SHOW=STOP+0x10;HIDE=STOP+0x20;NOOP=STOP+0x30
xp=json.loads((P/'level99-xp-progression.json').read_text());row=next(x for x in xp['unit_progressions'] if x['id']==1)
costs={int(k):v for k,v in row['costs'].items()};old_xp=[0]+[costs[k] for k in range(2,10)]
v=json.loads((P/'latest-version-port.json').read_text());idx=json.loads(Path(v['active_native_index']).read_text())
starts=sorted(set(x['rva'] for x in idx));cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(H,0x100000);u.mem_map(STACK,0x10000);u.mem_map(STOP,0x1000)
def q(p,x):u.mem_write(p,struct.pack('<Q',x&0xffffffffffffffff))
def i(p,x):u.mem_write(p,struct.pack('<i',x))
def rq(p):return struct.unpack('<Q',u.mem_read(p,8))[0]
def ri(p):return struct.unpack('<i',u.mem_read(p,4))[0]
def reg(r):return u.reg_read(r)
def ret(value=0):
 u.reg_write(UC_X86_REG_RAX,value&0xffffffffffffffff);sp=reg(UC_X86_REG_RSP)
 u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
def prepare_rip_references():
 # Mock metadata globals for precisely the native methods exercised below.
 ranges=[(0x1c07ec0,592),(0x1e0c880,528),(0x1c5abe0,112),(0x1c86680,240),
 (0x1c06c30,224),(0x1c067e0,112),(0x1ec8490,400),(0x1ec8250,160),(0x1ec7e00,144),
 (0x1c168a0,624),(0x1b56740,272),(0x1b56850,160),(0x1c0b490,320),
 (0x1cdc1c0,256),(0x1e0bef0,624),(0x1e0c3f0,208),(0x1ccfb00,688)]
 for r,n in ranges:
  for z in cs.disasm(pe.get_data(r,n),BASE+r):
   if z.mnemonic=='mov' and len(z.operands)==2 and z.operands[1].type==capstone.CS_OP_MEM and z.operands[1].mem.base==capstone.x86.X86_REG_RIP:
    q(z.address+z.size+z.operands[1].mem.disp,CLASS)
prepare_rip_references()
q(CLASS+0xb8,STATIC);i(CLASS+0xe0,1);q(STATIC,CONFIG);q(STATIC+0x58,1<<32)
i(DEF+0x10,1);i(DEF+0x90,1);i(EXP+0x10,1);q(EXP+0xb8,LIST);i(LIST+0x18,9)
q(PLAYER+0x30,MANAGER);q(PLAYER+0x138,PLAYER);q(PLAYER+0x28,EVENTS)
q(MANAGER+0x18,PLAYER);i(PLAYER+0xf4,1000000)
q(UI,VTABLE);q(UI+0x118,TEXT);q(VTABLE+0x1b8,SHOW);q(VTABLE+0x1c8,HIDE)
q(GAME,VTABLE);q(VTABLE+0x338,NOOP);q(CTX+0x10,GAME)
state=dict(alloc=H+0x30000,team=0,max_limit=0,owner=True,visible=False,enabled=False,
 action_error=0,supply_targets=[],enemy_actions=0,enemy_random_bounds=[])
def hook(uc,address,count,_):
 r=address-BASE
 if address==state.get('expression_end'):u.emu_stop();return
 if address==STOP:u.emu_stop();return
 if address==SHOW:state['visible']=True;ret();return
 if address==HIDE:state['visible']=False;ret();return
 if address==NOOP:ret();return
 if r in [0x318510,0x305160,0x3177a0,0x1287630,0xbd7510,0x3a4020,
          0x1c0a050,0x1f0b840,0x18d3b10,0x1286fa0,0x1cdebd0,0x1cdebf0]:ret()
 elif r==0x1c074f0:
  obj=reg(UC_X86_REG_RCX);q(obj+0x30,DS);q(obj+0x38,MAP);q(obj+0x18,AUX);ret()
 elif r==0x1c6cff0:ret(DEF)
 elif r in [0x1d0d470,0x1c20390,0x1f0bb70,0x1f0c770]:ret(0)
 elif r==0x1f0b5e0:ret(reg(UC_X86_REG_RCX))
 elif r==0x1d97700:
  key=reg(UC_X86_REG_EDX);ret(state['max_limit'] if key==4 else 0)
 elif r==0x2ea360:
  ptr=state['alloc'];state['alloc']+=0x400;u.mem_write(ptr,bytes(0x400));ret(ptr)
 elif r==0x1c308d0:ret(EXP)
 elif r in [0xc03eb0,0xbd8700]:ret(old_xp[reg(UC_X86_REG_EDX)])
 elif r==0x1c203d0:
  target=reg(UC_X86_REG_EDX);state['supply_targets'].append(target)
  # Same last-entry fallback as the unextended supply-price table.
  ret(100*min(target,8))
 elif r==0x1d234f0:ret(ri(PLAYER+0xf4)>=reg(UC_X86_REG_EDX))
 elif r==0x1c0c580:ret(state['owner'])
 elif r==0xaaaa70:ret(ACTION)
 elif r==0x1c0b600:
  i(reg(UC_X86_REG_R8),state['action_error']);ret(state['action_error']==0)
 elif r==0x21c7330:ret(TEXT)
 elif r==0x18ddbf0:state['enabled']=bool(reg(UC_X86_REG_EDX)&255);ret()
 elif r==0x94fc30:
  ret(GAME if rq(reg(UC_X86_REG_RSP))==BASE+0x1cdc272 else 0)
 elif r==0x1e0c3f0:ret(rq(state['team']+0x38)>>32)
 elif r==0x1c6d1e0:ret(costs[min(reg(UC_X86_REG_EDX)+1,99)])
 elif r==0xbcd2d0:
  ptr=reg(UC_X86_REG_RCX);u.mem_write(ptr,bytes(24));ret(ptr)
 elif r==0x129b340:ret(0) # Empty managed squad list in the fixture.
 elif r==0x1f04320:
  bound=reg(UC_X86_REG_EDX);assert bound>0
  state['enemy_random_bounds'].append(bound);ret(min(2,bound-1))
 elif r==0xa9c8a0:
  state['enemy_actions']+=1;team=state['team'];i(team+0x2c,ri(team+0x2c)+1);ret()
 elif r in [0x318720,0x318710,0x3187b0]:raise AssertionError(('Native exception',hex(r)))
u.hook_add(UC_HOOK_CODE,hook)
def run(rva,rcx=0,rdx=0,r8=0,r9=0,extra=()):
 for n,x in enumerate(NV):u.reg_write(x,0x700000+n)
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for off in range(0x28,0x68,8):q(SP+off,0)
 for n,x in enumerate(extra):q(SP+0x28+n*8,x)
 for r,x in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,r9)]:u.reg_write(r,x&0xffffffffffffffff)
 try:u.emu_start(BASE+rva,STOP+1,count=200000)
 except Exception as ex:raise AssertionError(('Native execution failed',hex(rva),hex(reg(UC_X86_REG_RIP)),str(ex))) from ex
 assert reg(UC_X86_REG_RIP)==STOP,('No return',hex(rva),hex(reg(UC_X86_REG_RIP)))
 assert reg(UC_X86_REG_RSP)==SP+8
 assert all(reg(x)==0x700000+n for n,x in enumerate(NV)),('ABI registers',hex(rva))
 return reg(UC_X86_REG_RAX)
def construct(index,limit=0):
 state.update(alloc=H+0x30000,max_limit=limit,visible=False,enabled=False,owner=True)
 q(STATIC,CONFIG);u.mem_write(CARD,bytes(0x200))
 run(0x1c07ec0,CARD,1,index,0)
 state['team']=rq(CARD+0x48)
 assert ri(state['team']+0x2c)==index
 return state['team']
def map_check():
 i(ERR,-1);answer=bool(run(0x1cdc180,CTX,PLAYER,CARD,ERR)&255)
 return answer,ri(ERR)
def button():
 error=run(0x1c168a0,MANAGER,CARD)
 allowed,map_error=map_check()
 state['action_error']=error or (0 if allowed else map_error)
 state['visible']=False;state['enabled']=False
 run(0x1b56740,UI,PLAYER,CARD)
 return state['visible'],state['enabled']
# Control: execute the original constructor and action with the exact same fixture.
for edit in m['edits']:
 u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['before']))
 u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+16)
team=construct(8);q(team+0x38,costs[10]<<32)
assert ri(team+0x30)==8 and button()==(False,False) and map_check()==(False,13)
control=dict(reproduced=True,unit_level=9,stored_maximum_level=9,button_hidden=True,map_action_error=13)
for edit in m['edits']:
 u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['after']))
 u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+16)
constructor_cases=0;visibility_cases=0;promotion_cases=[]
for index in range(99):
 team=construct(index);constructor_cases+=1;assert ri(team+0x30)==98
 required=costs[min(index+2,99)]
 q(team+0x38,required<<32);i(PLAYER+0xf4,1000000)
 assert button()==((True,True) if index<98 else (False,False)),('Ready button',index+1,state)
 visibility_cases+=1
 if index<98:
  assert state['supply_targets'][-1]==index+1
  q(team+0x38,(required-1)<<32);assert button()==(False,False);visibility_cases+=1
  q(team+0x38,required<<32);i(PLAYER+0xf4,0);assert button()==(True,False);visibility_cases+=1
  i(PLAYER+0xf4,1000000);state['owner']=False;assert button()==(False,False);visibility_cases+=1
  state['owner']=True
 if index in [7,8,9,48,97]:
  q(team+0x38,required<<32)
  assert map_check()==(True,0)
  run(0x1cdc1c0,CTX,PLAYER,CARD,HISTORY)
  assert ri(team+0x2c)==index+1,('Promotion write',index)
  promotion_cases.append(dict(from_level=index+1,to_level=index+2,stored_level_after=ri(team+0x2c)+1))
for limit in [1,3,9,99,200]:
 team=construct(0,limit);assert ri(team+0x30)==min(limit-1,98);constructor_cases+=1
 if limit<=99:
  i(team+0x2c,limit-1);q(team+0x38,costs[99]<<32)
  assert button()==(False,False);visibility_cases+=1
# Full enemy UpgradeUnit: native budget arithmetic and native remaining-level cap.
enemy_cases=[]
for index in [8,9,48,97]:
 team=construct(index);q(STATIC,0)
 q(BUILDER+0x10,GAME);q(GAME+0x40,RANDOM);q(BUILDER+0x18,PLAYER)
 q(BUILDER+0x20,BUDGET);i(BUILDER+0x30,10000);q(BUILDER+0x40,HELPER)
 i(BUDGET+0x10,0);i(BUDGET+0x14,80000)
 state['enemy_actions']=0;state['enemy_random_bounds']=[]
 run(0x1ccfb00,BUILDER,CARD)
 expected=min(3,98-index)
 assert state['enemy_actions']==expected and ri(team+0x2c)==index+expected
 enemy_cases.append(dict(from_level=index+1,to_level=ri(team+0x2c)+1,actions=state['enemy_actions'],random_bounds=state['enemy_random_bounds']))
# Execute the duplicated selection expression, using the same binary instructions.
expression_cases=0
for rva,end in [(0x1ccfc2e,0x1ccfc3a),(0x1ccf975,0x1ccf981)]:
 for current in [0,8,9,48,97,98]:
  for budget in [0,1,3,50,100]:
   u.reg_write(UC_X86_REG_EAX,current);u.reg_write(UC_X86_REG_EBX,budget)
   state['expression_end']=BASE+end
   try:u.emu_start(BASE+rva,STOP+1,count=10)
   except Exception as ex:raise AssertionError(('Expression',hex(rva),current,budget,hex(reg(UC_X86_REG_RIP)),str(ex))) from ex
   assert reg(UC_X86_REG_RIP)==BASE+end
   assert reg(UC_X86_REG_EDX)==min(98-current,budget);expression_cases+=1
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),ASLR_base=hex(BASE),
 original_failure_control=control,actual_CardElement_and_MechTeam_constructor_cases=constructor_cases,
 native_Promote_button_visibility_cases=visibility_cases,native_promotion_execution_cases=promotion_cases,
 native_enemy_upgrade_cases=enemy_cases,enemy_remaining_level_expression_cases=expression_cases,
 original_lower_caps_preserved=True,nonvolatile_registers_and_stack_preserved=True,
 limitations='Native x64 executes in a CPU emulator. Managed object allocation/config lookup, action-dispatch result transfer, Unity UI/text calls and empty squad/event collections are mocked. Actual gameplay and save/reload not tested.')
name='native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json'
output=Path(sys.argv[sys.argv.index('--output')+1]) if '--output' in sys.argv else R/name
output.write_text(json.dumps(report,indent=2),encoding='utf8')
print(json.dumps(report,indent=2))
