"""Execute original versus batched native generators with identical boundaries."""
from pathlib import Path
import hashlib, json, random, struct, sys
P=Path(__file__).resolve().parent
sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
m=json.loads((P/'latest-wave-promotion-batch.json').read_text());R=Path(m['run'])
capm=json.loads((P/'latest-complete-survival-bundle.json').read_text());R=Path(capm['run']);b=Path(capm['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase
H=0x1000000;STACK=0x10000000;SP=STACK+0x3f0008;STOP=BASE+0x10000000
CLASS=H+0x100;STATIC=H+0x1000;SERVICE=H+0x2000;VIEW=H+0x3000
AUX1=H+0x4000;AUX2=H+0x5000;AUX3=H+0x6000;BATTLEVIEW=H+0x7000
MANAGER=H+0x8000;EXTRA=H+0x9000;SELECT=H+0xa000;HIGHLIGHT=H+0xb000
BUILDER=H+0xc000;PLAYER=H+0xd000;OTHERPLAYER=H+0xe000;UNITS=H+0xf000
GAME=H+0x10000;VTABLE=H+0x11000;BUDGET=H+0x12000;RANDOM=H+0x13000
LIST=H+0x14000;PRED=H+0x15000;HELPER=H+0x16000;PERFORMER=H+0x17000
ACTION=H+0x18000;BATTLE=H+0x19000;METHOD1=H+0x1a000;METHOD2=H+0x1b000
RCLASS=H+0x1c000;RSTATIC=H+0x1d000;TEXT=H+0x1e000;EMPTY=H+0x1f000
THREAD=STOP+0x20;NOOP=STOP+0x40;MOCKBASE=STOP+0x100;OBSERVE=STOP+0x300
F={k:v['rva'] for k,v in m['functions'].items()}
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(H,0x800000);u.mem_map(STACK,0x400000);u.mem_map(STOP,0x10000)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
ks=Ks(KS_ARCH_X86,KS_MODE_64)
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,
    UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
def q(p,x):u.mem_write(p,struct.pack('<Q',x&0xffffffffffffffff))
def i(p,x):u.mem_write(p,struct.pack('<i',x))
def rq(p):return struct.unpack('<Q',u.mem_read(p,8))[0]
def ri(p):return struct.unpack('<i',u.mem_read(p,4))[0]
def reg(r):return u.reg_read(r)
def ret(x=0):
 u.reg_write(UC_X86_REG_RAX,x&0xffffffffffffffff);sp=reg(UC_X86_REG_RSP)
 u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
def argc():return [reg(x) for x in [UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9]]

# Mock metadata resolution and Unity boundaries. The actual generator, GRWhile,
# its per-squad random upgrade loop, client performer, and new hooks execute.
ranges=[(0x1ccf310,720),(0x1ccf710,112),(0x1ccf780,896),(0x1ccfb00,688),
 (0x1f08460,224),(0x16df620,1456)]
for r,n in ranges:
 for z in cs.disasm(pe.get_data(r,n),BASE+r):
  for operand in z.operands:
   if operand.type==capstone.CS_OP_MEM and operand.mem.base==capstone.x86.X86_REG_RIP:
    p=z.address+z.size+operand.mem.disp
    if z.mnemonic=='cmp' and z.op_str.startswith('byte ptr'):u.mem_write(p,b'\x01')
    elif z.mnemonic=='mov':q(p,CLASS)
def rip_target(r):
 z=next(cs.disasm(pe.get_data(r,15),BASE+r));return z.address+z.size+z.operands[1].mem.disp
q(rip_target(0x1ccf4de),METHOD1);q(rip_target(0x1ccf502),METHOD2)
q(METHOD1,BASE+0x1ccf710);q(METHOD2,BASE+0x1ccf780)
q(rip_target(0x1ccf744),RCLASS)
q(CLASS+0xb8,STATIC);i(CLASS+0xe0,1);q(CLASS+0x20,AUX1)
q(AUX1+0xc0,AUX2);q(AUX2+0x10,AUX3);q(AUX3+0xb8,STATIC)
u.mem_write(AUX1+0x135,b'\x01');u.mem_write(AUX3+0x135,b'\x01')
q(STATIC,SERVICE);q(STATIC+8,PRED);q(SERVICE+0xc0,VIEW)
q(SERVICE+0x90,BATTLEVIEW);q(SERVICE+0x88,VIEW);q(SERVICE+0x98,SELECT)
q(BATTLEVIEW+0x48,VIEW);q(RCLASS+0xb8,RSTATIC);i(RCLASS+0xe0,1);i(RSTATIC,0)
u.mem_write(EXTRA+0x72,b'\x01')
q(BUILDER+0x10,GAME);q(BUILDER+0x18,PLAYER);q(BUILDER+0x20,BUDGET)
q(BUILDER+0x28,VIEW)
i(BUILDER+0x30,15000);q(BUILDER+0x40,HELPER)
q(PLAYER+0x30,UNITS);q(UNITS+0x38,LIST)
q(GAME,VTABLE);q(GAME+0x40,RANDOM);q(VTABLE+0x308,NOOP);q(VTABLE+0x310,0)
q(VTABLE+0x318,NOOP);q(VTABLE+0x320,0)
q(BASE+m['thread_id_iat_rva'],THREAD)
# The mocked base performer retains one level increment and gameplay observer
# per action. Original base performer bytes are separately verified unchanged
# and exercised by the existing native promotion regression test.
mock=f'''
 sub rsp,0x58
 mov [rsp+0x20],rcx
 mov [rsp+0x28],rdx
 mov [rsp+0x30],r8
 mov [rsp+0x38],r9
 mov rax,[r8+0x48]
 inc dword ptr [rax+0x2c]
 mov rcx,r8
 call {OBSERVE}
 mov rcx,{BATTLE}
 mov rdx,[rsp+0x28]
 mov r8,[rsp+0x30]
 mov r9,0x123456
 mov qword ptr [rsp+0x20],0x987654
 call {BASE+0x1bd0b50}
 add rsp,0x58
 ret
'''
u.mem_write(MOCKBASE,bytes(ks.asm(mock,addr=MOCKBASE)[0]))
state={}
def draw(bound,kind):
 assert bound>0
 value=state['rng'].randrange(bound);state['draws'].append((kind,bound,value));return value
def level(card):return ri(rq(card+0x48)+0x2c)
def hook(uc,address,size,_):
 r=address-BASE
 if address==STOP:u.emu_stop();return
 if address==THREAD:ret(state.get('thread',222));return
 if address==NOOP:ret();return
 if address==OBSERVE:
  card=reg(UC_X86_REG_RCX);state['actions'].append((card,level(card)))
  state['xp'][card]=state['xp'].get(card,0)+100+level(card)
  ret();return
 if r==0x1bd0b56:
  cx,dx,card,flag=argc();assert dx in [PLAYER,OTHERPLAYER]
  assert flag==0x123456 and rq(reg(UC_X86_REG_RSP)+32+0x28)==0x987654
  state['rebuilds'].append((card,level(card)))
  # The entry trampoline has executed the original four pushes.
  sp=reg(UC_X86_REG_RSP)
  for rr in [UC_X86_REG_R12,UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RBX]:
   u.reg_write(rr,rq(sp));sp+=8
  u.reg_write(UC_X86_REG_RSP,sp);ret();return
 if r==0x1cdc1c0:u.reg_write(UC_X86_REG_RIP,MOCKBASE);return
 if r in [0x318510,0x305160,0x3177a0,0x3a4020,0x1cdebd0,0x1cdebf0]:ret();return
 if r==0x2ea360:
  p=state['alloc'];state['alloc']+=0x200;u.mem_write(p,bytes(0x200));ret(p);return
 if r==0x9fa9f0:ret(LIST);return
 if r==0x14ed8f0:ret(LIST);return
 if r==0x14f24a0:q(reg(UC_X86_REG_RCX),0);ret();return
 if r==0x4b14c0:
  cx,dx,meth,_=argc();q(cx+0x18,rq(meth));q(cx+0x40,dx);q(cx+0x28,meth);ret();return
 if r==0xa7b960:
  cards=state['candidates'];ret(cards[draw(len(cards),'unit')] if cards else 0);return
 if r==0x15b74c0:
  card=reg(UC_X86_REG_RDX);state['candidates'].remove(card);i(LIST+0x18,len(state['candidates']));ret(1);return
 if r==0x1c06aa0:
  card=reg(UC_X86_REG_RCX);cost=state['costs'][card]
  ret(cost*(1+level(card)//20) if state.get('vary_cost') else cost);return
 if r==0x1c203d0:ret(50);return
 if r==0x1c06850:ret(level(reg(UC_X86_REG_RCX))+1);return
 # Execute the real native level getter.
 if r==0x1c06d30:ret(level(reg(UC_X86_REG_RCX))>=98);return
 if r==0x1f04320:ret(draw(reg(UC_X86_REG_EDX),'batch'));return
 if r==0xa9c8a0:
  _,player,card,_=argc()
  u.reg_write(UC_X86_REG_RCX,PERFORMER);u.reg_write(UC_X86_REG_RDX,player)
  u.reg_write(UC_X86_REG_R8,card);u.reg_write(UC_X86_REG_R9,ACTION)
  q(reg(UC_X86_REG_RSP)+0x28,0);q(reg(UC_X86_REG_RSP)+0x30,0)
  u.reg_write(UC_X86_REG_RIP,BASE+0x16df620);return
 if r==0x1ce6730:ret(sum(state['costs'][c]*(level(c)+1) for c in state['cards']));return
 if r in [0x305970,0x1c0bea0,0x200b430,0x200b040]:ret(TEXT);return
 if r==0x1704050:state['closes']+=1;ret();return
 if r==0x1705360:state['animations']+=1;ret();return
 if r==0x19307a0:
  state['visuals'].append((reg(UC_X86_REG_R8),level(reg(UC_X86_REG_R8))));ret();return
 if r==0x1c37150:ret(EXTRA);return
 if r==0x1bc3030:ret();return
 if r==0x1be4f60:ret(MANAGER);return
 if r==0x1bfd340:ret(EMPTY);return
 if r==0xbcd2d0:
  p=reg(UC_X86_REG_RCX);u.mem_write(p,bytes(24));ret(p);return
 if r==0x129b340:ret(0);return
 if r in [0x1be73c0,0x1a467d0,0x1738b70]:ret();return
 if r==0x1be4bd0:ret(HIGHLIGHT);return
 if r in [0x318720,0x3187b0]:raise AssertionError(('Unexpected native exception',hex(r)))
u.hook_add(UC_HOOK_CODE,hook)

def run(rva,args=(0,0,0,0),extra=(),nv_override=None):
 for n,rr in enumerate(NV):u.reg_write(rr,0x770000+n)
 if nv_override:
  for rr,value in nv_override.items():u.reg_write(rr,value)
 nv_expected={rr:reg(rr) for rr in NV}
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for j in range(0x28,0x80,8):q(SP+j,0)
 for j,value in enumerate(extra):q(SP+0x28+j*8,value)
 for rr,value in zip([UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9],args):u.reg_write(rr,value)
 try:u.emu_start(BASE+rva,STOP+1,count=12000000)
 except BaseException as ex:
  sp=reg(UC_X86_REG_RSP)
  raise AssertionError(('Native run',hex(rva),hex(reg(UC_X86_REG_RIP)),
   'scenario',globals().get('scenario'),'seed',globals().get('seed'),
   'registers',[hex(x) for x in argc()],
   'stack',[hex(rq(sp+j*8)) for j in range(14)],str(ex))) from ex
 assert reg(UC_X86_REG_RIP)==STOP,('No return',hex(rva),hex(reg(UC_X86_REG_RIP)))
 assert reg(UC_X86_REG_RSP)==SP+8,('Stack',hex(rva),hex(reg(UC_X86_REG_RSP)))
 assert all(reg(rr)==value for rr,value in nv_expected.items()),('Nonvolatile register',hex(rva))
 return reg(UC_X86_REG_RAX)

def reset(seed,budget,levels,costs,vary=False):
 state.clear();state.update(rng=random.Random(seed),draws=[],actions=[],rebuilds=[],visuals=[],
  xp={},closes=0,animations=0,cards=[],candidates=[],costs={},alloc=H+0x300000,thread=222,vary_cost=vary)
 q(BASE+m['state_rva'],0);q(BUILDER+0x38,0);i(BUDGET+0x10,0);i(BUDGET+0x14,budget)
 for j,(lev,cost) in enumerate(zip(levels,costs)):
  card=H+0x40000+j*0x400;team=card+0x200
  q(card+0x48,team);q(card+0x10,card+0x100);i(team+0x2c,lev)
  state['cards'].append(card);state['costs'][card]=cost
 state['candidates']=list(state['cards']);i(LIST+0x18,len(state['cards']))

def snapshot():
 return dict(draws=list(state['draws']),actions=list(state['actions']),xp=dict(state['xp']),
  spent=ri(BUDGET+0x10),levels=[level(c) for c in state['cards']],
  rebuilds=list(state['rebuilds']),visuals=list(state['visuals']),animations=state['animations'])

def set_original(original):
 for edit in m['edits']:
  if edit['rva'] is None:continue
  data=bytes.fromhex(edit['before'] if original else edit['after'])
  u.mem_write(BASE+edit['rva'],data);u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+len(data))


CAPINFO=H+0x22000;q(GAME+0x30,CAPINFO)
A={n:x['rva'] for n,x in capm['wave_cap_functions'].items()}
helper_cases=0
for wave in range(1,101):
 i(GAME+0x64,wave);i(CAPINFO+0x58,3);i(CAPINFO+0x5c,0)
 for suffix,rr in [('rsi',UC_X86_REG_RSI),('rdi',UC_X86_REG_RDI)]:
  run(A['cap_'+suffix],nv_override={rr:BUILDER});assert reg(UC_X86_REG_EDX)==min(98,wave+8)
  helper_cases+=1
cases=[]
for seed in range(4):
 for wave in [1,2,11,14,30,89,90,100]:
  cap=min(98,wave+8);levels=[0,max(0,cap-1),cap,min(98,cap+2)]
  reset(seed,2000000,levels,[50,100,200,400]);i(GAME+0x64,wave);i(CAPINFO+0x58,3);i(CAPINFO+0x5c,0)
  run(F['scope_entry'],(BUILDER,0,0,0));after=snapshot()
  assert all(l<=max(start,cap) for start,l in zip(levels,after['levels'])),(seed,wave,after['levels'])
  assert all(l<=cap for c,l in after['actions'])
  assert after['levels']==[max(start,cap) for start in levels],(seed,wave,after['levels'])
  assert after['spent']<=2000000 and ri(LIST+0x18)==0
  changed=list(dict.fromkeys(c for c,l in after['actions']))
  assert [c for c,l in after['rebuilds']]==changed and after['rebuilds']==after['visuals']
  assert after['animations']==0 and rq(BASE+m['state_rva'])==0
  cases.append(dict(seed=seed,wave=wave,displayed_cap=cap+1,final_levels=[x+1 for x in after['levels']],spent=after['spent'],promotions=len(after['actions'])))
# In co-op and Practice the same bytecode must yield the same results as before the cap.
controls=0
calls=[e for e in capm['wave_cap_edits'] if e.get('rva') in [0x1ccf975,0x1ccfc2e,0x1ccfa28,0x1ccfce7]]
for mode,mm in [(3,1),(0,0)]:
 for original in [True,False]:
  for e in calls:
   raw=bytes.fromhex(e['before'] if original else e['after']);u.mem_write(BASE+e['rva'],raw);u.ctl_remove_cache(BASE+e['rva'],BASE+e['rva']+len(raw))
  reset(42,200000,[0,8,20,90],[50,100,200,400]);i(GAME+0x64,14);i(CAPINFO+0x58,mode);i(CAPINFO+0x5c,mm)
  run(F['scope_entry'],(BUILDER,0,0,0));current=snapshot()
  if original:before=current
  else:assert current==before;controls+=1
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),base=hex(BASE),all_100_waves_checked_on_both_paths=helper_cases,full_generator_cases=len(cases),coop_and_practice_control_cases=controls,batch_cap_and_candidate_retirement_verified=True,budgets_and_final_squad_rebuild_optimization_preserved=True,examples=cases[:8],limitations='Actual native upgrade loop and cap helpers execute in an emulator; managed containers, RNG draws, gameplay performer and Unity boundaries are mocked. Not tested in-game.')
(R/('wave-cap-aslr.json' if '--aslr' in sys.argv else 'wave-cap-original-base.json')).write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k!='examples'},indent=2))
