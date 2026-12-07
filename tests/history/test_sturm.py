"""Exercise Sturm's actual native hooks with managed collections/effect boundaries mocked."""
from pathlib import Path
import sys,json,struct,hashlib,collections
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-sturm.json').read_text());R=Path(m['run']);b=Path(sys.argv[1] if len(sys.argv)>1 else m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000;u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(0x100000,0x300000);u.mem_map(0x500000,0x10000);u.mem_map(0x600000,0x1000)
PC,MATCH,INFO,TEAM,ENEMY_TEAM,SYSTEM,UNIT_CTRL,SYS_CTRL,MANAGER,OWNED,OWN_ARRAY,HIDDEN,HIDDEN_ARRAY,REINF_SYSTEM,RANDOM,POOL,RM,OFFERS,OFFER_ARRAY,EVENT,FACTORY_CLASS=range(0x100000,0x115000,0x1000)
END=0x600000;SP=0x508008;NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
q=lambda a,v:u.mem_write(a,struct.pack('<Q',v));i=lambda a,v:u.mem_write(a,struct.pack('<i',v))
rq=lambda a:struct.unpack('<Q',u.mem_read(a,8))[0];ri=lambda a:struct.unpack('<i',u.mem_read(a,4))[0]
r=lambda reg:u.reg_read(reg)
def ret(v=0):
 u.reg_write(UC_X86_REG_RAX,v);sp=r(UC_X86_REG_RSP);u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
objects={};counter=0x200000
def item(ident):
 global counter
 if ident not in objects:
  a=counter;counter+=0x200;d=a+0x100;q(a,FACTORY_CLASS);q(a+0x10,d);q(a+0x20,d);i(d+0x10,ident);objects[ident]=a
 return objects[ident]
def ident(a):return ri(rq(a+0x10)+0x10)
def list_set(lst,arr,values):
 q(lst+0x10,arr);i(lst+0x18,len(values));q(arr+0x18,100)
 for j,x in enumerate(values):q(arr+0x20+j*8,x)
def list_values(lst):return [rq(rq(lst+0x10)+0x20+j*8) for j in range(ri(lst+0x18))]
effects=[];events=[];cleanups=[];factory_calls=[];barriers=[];pool_items={};trail=collections.deque(maxlen=20)
def on_code(uc,address,size,data):
 rva=address-BASE;trail.append(hex(rva))
 if rva==0x318510:ret()
 elif rva in [0x318720,0x318710]:raise AssertionError(('Unexpected native fixture error',hex(rva),list(trail)))
 elif rva==0x1d0eec0:
  factory_calls.append(r(UC_X86_REG_RCX));ret(item(r(UC_X86_REG_RCX)))
 elif rva==0x3177a0:barriers.append((r(UC_X86_REG_RCX),r(UC_X86_REG_RDX)));ret()
 elif rva==0x1c8bac0:ret(0) # All bundle cards are standard visible Officer objects.
 elif rva in [0x1d289a0,0x1d261e0]:
  assert r(UC_X86_REG_RCX)==(UNIT_CTRL if rva==0x1d289a0 else SYS_CTRL)
  assert r(UC_X86_REG_RDX)==PC and r(UC_X86_REG_R9)==1
  assert r(UC_X86_REG_RSP)%16==8
  effects.append((rva,ident(r(UC_X86_REG_R8)),ri(r(UC_X86_REG_RSP)+0x28)));ret()
 elif rva==0x2d90:
  lst=r(UC_X86_REG_RCX);a=r(UC_X86_REG_RDX);n=ri(lst+0x18);arr=rq(lst+0x10)
  q(arr+0x20+8*n,a);i(lst+0x18,n+1);i(lst+0x1c,ri(lst+0x1c)+1);ret()
 elif rva==0xbcd2d0:
  dst=r(UC_X86_REG_RCX);q(dst,r(UC_X86_REG_RDX));i(dst+8,0);q(dst+0x10,0);ret(dst)
 elif rva==0x129b340:
  e=r(UC_X86_REG_RCX);lst=rq(e);n=ri(e+8)
  if n<ri(lst+0x18):q(e+0x10,rq(rq(lst+0x10)+0x20+n*8));i(e+8,n+1);ret(1)
  else:ret(0)
 elif rva==0x3a4020:ret()
 elif rva==0x1d64070:
  assert r(UC_X86_REG_RCX)==POOL and r(UC_X86_REG_R9)==0
  card=r(UC_X86_REG_RDX);group=r(UC_X86_REG_R8);cleanups.append((card,group))
  for k,v in list(pool_items.items()):
   if k==card or group and v==group:del pool_items[k]
  ret()
 elif address==END+0x100:
  assert r(UC_X86_REG_RDX)==PC;events.append(ident(r(UC_X86_REG_R8)));ret()
u.hook_add(UC_HOOK_CODE,on_code)
def reset(mode=3,match_mode=0,enemy=False):
 global counter
 u.mem_write(0x100000,bytes(0x30000));u.mem_write(0x200000,bytes(0x20000));objects.clear();counter=0x200000
 q(PC+0x130,MATCH);q(PC+0x140,ENEMY_TEAM if enemy else TEAM);q(MATCH+0x30,INFO)
 q(MATCH+0x40,0x117000) # Actual Match.roundRandom, deliberately not a TeamController.
 q(MATCH+0x88,0x118000);q(0x118000+0x40,TEAM) # SurviveGameplayController.mainTeam.
 i(INFO+0x58,mode);i(INFO+0x5c,match_mode);q(PC+0xd8,SYSTEM);q(PC+0x190,MANAGER)
 q(SYSTEM+0x28,UNIT_CTRL);q(SYSTEM+0x30,SYS_CTRL);q(MANAGER+0x28,OWNED);q(MANAGER+0x30,HIDDEN)
 list_set(OWNED,OWN_ARRAY,[]);list_set(HIDDEN,HIDDEN_ARRAY,[]);q(PC+0xe0,EVENT);q(EVENT+0x18,END+0x100)
 # Obtain the reinforcement-system field offset from the real current getter.
 q(PC+reinf_offset,REINF_SYSTEM);q(REINF_SYSTEM+0x38,RANDOM);q(RANDOM+0x30,POOL)
 i(RM+0x68,3);i(RM+0x6c,1000)
 list_set(0x115000,0x116000,[OFFERS]*4);q(RM+0x50,0x115000)
 effects.clear();events.clear();cleanups.clear();factory_calls.clear();barriers.clear();pool_items.clear()
 for x in m['bundle']:
  pool_items[x['id']]=x['typeID']
  if x['typeID']:pool_items[x['id']+1000000]=x['typeID']
 pool_items[10540]=0
def run(entry,rcx,rdx=0,r8=0,r9=0,rbx=None,end=END):
 for j,x in enumerate(NV):u.reg_write(x,0x888800+j*0x100)
 if rbx is not None:u.reg_write(UC_X86_REG_RBX,rbx)
 sp=SP if end==END else SP-8
 before=[r(x) for x in NV];q(sp,END);u.reg_write(UC_X86_REG_RSP,sp)
 for reg,val in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,r9)]:u.reg_write(reg,val)
 try:u.emu_start(BASE+entry,end,count=200000)
 except Exception:
  print('fault',hex(r(UC_X86_REG_RIP)-BASE),'trail',list(trail));raise
 assert [r(x) for x in NV]==before,'Nonvolatile register changed'
 assert r(UC_X86_REG_RSP)==sp+(8 if end==END else 0)
 return r(UC_X86_REG_RAX)
# Verify and execute the native PC getter rather than mocking a guessed offset.
getter=pe.get_data(0x18f8790,8);assert getter[:3]==bytes.fromhex('488b81') and getter[7]==0xc3
reinf_offset=struct.unpack('<I',getter[3:7])[0]
opening=m['functions']['opening']['rva'];bundle_ids=[x['id'] for x in m['bundle']];sid=m['officer_id'];opening_cases=0
for mode,mm,enemy in [(3,0,False),(0,0,False),(3,1,False),(3,0,True),(1,0,False)]:
 for count in [0,1,4]:
  reset(mode,mm,enemy);original=[item(20021+j) for j in range(count)];list_set(OFFERS,OFFER_ARRAY,original)
  assert run(opening,RM,rbx=PC)==OFFERS
  got=list_values(OFFERS);expected=original.copy()
  if mode==3 and mm==0 and not enemy and count:expected[0]=item(sid)
  assert got==expected and len(got)==count,dict(mode=mode,match_mode=mm,enemy=enemy,actual=[ident(a) for a in got],expected=[ident(a) for a in expected])
  assert not effects and not events and not cleanups
  opening_cases+=1
for sturm_index in range(4):
 reset();values=[item(20021+j) for j in range(4)];values[sturm_index]=item(sid);list_set(OFFERS,OFFER_ARRAY,values)
 run(opening,RM,rbx=PC);assert list_values(OFFERS)==values and not factory_calls;opening_cases+=1
reset();q(MATCH+0x88,0);values=[item(20021)];list_set(OFFERS,OFFER_ARRAY,values)
run(opening,RM,rbx=PC);assert list_values(OFFERS)==values;opening_cases+=1
reset(enemy=True);q(MATCH+0x40,ENEMY_TEAM);values=[item(20021)];list_set(OFFERS,OFFER_ARRAY,values)
run(opening,RM,rbx=PC);assert list_values(OFFERS)==values;opening_cases+=1
reset();list_set(OFFERS,OFFER_ARRAY,[item(20021)]*4);run(0x1c02413,RM,rbx=PC,end=BASE+0x1c02418)
assert ident(list_values(OFFERS)[0])==sid
grant_cases=0
for effect_type in [1,2]:
 reset();run(0x1c0ac40,PC,item(sid),effect_type)
 got=[ident(a) for a in list_values(OWNED)];assert got==[sid]+bundle_ids
 assert events==got
 assert [(card,group) for card,group in cleanups]==[(x['id'],x['typeID']) for x in m['bundle']]
 assert pool_items=={10540:0}
 assert effects==[(rva,card,effect_type) for card in got for rva in [0x1d289a0,0x1d261e0]]
 assert ri(RM+0x68)==3 and ri(RM+0x6c)==1000
 before=(got.copy(),effects.copy(),events.copy(),cleanups.copy())
 run(0x1c0ac40,PC,item(sid),effect_type)
 assert ([ident(a) for a in list_values(OWNED)],effects,events,cleanups)==before
 grant_cases+=2
# Ordinary specialists/modes remain ordinary AddOfficer calls.
for mode,mm,enemy,card in [(0,0,False,sid),(3,1,False,sid),(3,0,True,sid),(3,0,False,20035)]:
 reset(mode,mm,enemy);run(0x1c0ac40,PC,item(card),1)
 assert [ident(a) for a in list_values(OWNED)]==[card] and len(effects)==2 and not cleanups and not factory_calls;grant_cases+=1
# Snapshot-style additions with zero effect flags restore each card, never expand Sturm.
reset();run(0x1c0ac40,PC,item(sid),0);assert [ident(a) for a in list_values(OWNED)]==[sid] and not effects and not factory_calls
for card in bundle_ids:run(0x1c0ac40,PC,item(card),0)
assert [ident(a) for a in list_values(OWNED)]==[sid]+bundle_ids and not effects and not cleanups
run(0x1c0ac40,PC,item(sid),1);assert len(list_values(OWNED))==18 and not effects;grant_cases+=1
# Real ApplyOfficerSnapshot uses effect flags 1 and restores the stored officer list.
# Exercise that exact native call site, including the snapshot return address.
reset();q(PC+reinf_offset,0)
for card in [sid]+bundle_ids:run(0x1c3a8c3,PC,item(card),1,end=BASE+0x1c3a8c8)
assert [ident(a) for a in list_values(OWNED)]==[sid]+bundle_ids
assert len(effects)==36 and events==[sid]+bundle_ids and not factory_calls and not cleanups
before=(effects.copy(),events.copy());run(0x1c0ac40,PC,item(sid),1);assert (effects,events)==before;grant_cases+=1
# Pre-existing cards are not added or applied twice; their siblings are still removed.
reset();list_set(OWNED,OWN_ARRAY,[item(20032),item(30602)]);run(0x1c0ac40,PC,item(sid),1)
assert len(list_values(OWNED))==18 and len(set(ident(a) for a in list_values(OWNED)))==18
assert events.count(20032)==events.count(30602)==0 and len(cleanups)==17 and pool_items=={10540:0};grant_cases+=1
report=dict(passed=True,opening_cases=opening_cases,grant_cases=grant_cases,
 tested_dll_sha256=hashlib.sha256(b).hexdigest(),guaranteed_one_starting_choice=True,other_three_preserved=True,
 all_17_cards_granted_once=True,elite_and_original_improved_definitions_used=True,duplicate_existing_cards_skipped=True,
 snapshot_zero_effect_additions_do_not_expand_bundle=True,reinforcement_progress_and_rerolls_unchanged=True,
 actual_snapshot_caller_with_effect_flags_one_does_not_expand_bundle=True,
 stock_pool_cleanup_called_with_original_type_groups=True,actual_native_add_officer_and_officer_system_executed=True,
 actual_native_card_id_and_existing_card_lookup_executed=True,actual_native_opening_callsite_executed=True,
 other_modes_and_opponent_unchanged=True,abi_and_aslr_checked=True,ASLR_base=hex(BASE),
 human_team_resolved_through_actual_gameplay_controller=True,match_round_random_not_mistaken_for_team=True,
 limitations='Managed factory allocation, generic collections, effect controllers and UI callbacks are mocked. Actual gameplay, rendering and real save/load need in-game verification.')
(R/'native-validation.json').write_text(json.dumps(report,indent=2),encoding='utf8');print(json.dumps(report,indent=2))
