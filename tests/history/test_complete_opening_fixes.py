"""Execute opening reroll helpers; Unity and managed generator boundaries mocked."""
from pathlib import Path
import json,sys
P=Path(__file__).resolve().parent
m=json.loads((P/'latest-complete-survival-bundle.json').read_text());R=Path(m['run'])
template=P/'survival-native-reroll-bonuses/20261205T002600777322Z/tests/test_solo_survival_rerolls.py'
text=template.read_text();prefix=text[:text.index('for gm, mm in ')]
prefix=prefix.replace("m = json.loads((OUT / 'latest-solo-survival-rerolls.json').read_text())", "m=json.loads((OUT/'latest-complete-survival-bundle.json').read_text());m['data_rva']=m['opening_state_rva'];m['action_type_rva']=m['opening_action_type_rva'];m['hide_method_rva']=m['opening_click_method_rva'];m['pad_type_rva']=0;m['original_trampolines']={}")
prefix=prefix.replace("b = Path(sys.argv[1] if len(sys.argv) > 1 else m['files'][0]['staged']).read_bytes()", "b=Path(m['files'][0]['backup' if '--old-control' in sys.argv else 'staged']).read_bytes()")
prefix=prefix.replace('BASE = 6979321856',"BASE=0x180000000 if '--original-base' in sys.argv else 0x1a0000000")
exec(compile(prefix,str(template),'exec'),globals())
CLIENT=HEAP+0x80000;OPEN=HEAP+0x81000;PLAY=HEAP+0x82000;TEAM=HEAP+0x83000
ADV=HEAP+0x84000;CAND=HEAP+0x85000;ADVLIST=HEAP+0x86000;ADVARR=HEAP+0x87000
ICONS=HEAP+0x88000;ICONARR=HEAP+0x89000;UI=HEAP+0x8a000;CALLBACK=HEAP+0x8b000
LIVE=HEAP+0x8c000;LIVEARR=HEAP+0x8d000;OLDREC=HEAP+0x8e000;OLDLIST=HEAP+0x8f000
OLDARR=HEAP+0x90000;OTHERREC=HEAP+0x91000;NEWGEN=HEAP+0x92000;GCLASS=HEAP+0x93000
NEWPOOL=HEAP+0x94000;NEWPOOLARR=HEAP+0x95000;NEWREC=HEAP+0x96000;NEWLIST=HEAP+0x97000
NEWARR=HEAP+0x98000;PLAYERDATA=HEAP+0x99000;SOURCELIST=HEAP+0x9a000;SOURCEARR=HEAP+0x9b000
fresh_alloc=HEAP+0xb0000
state={'selected':False,'empty':False,'prepared':0,'created':[],'destroyed':[],'next':fresh_alloc}
q(MED+0x38,CLIENT);q(CLIENT+0x98,HEAP+0x1d0000);q(CLIENT+0x100,PC);q(CLIENT+0x48,OPEN)
q(PC+0x140,TEAM);q(MATCH+0x88,PLAY);q(PLAY+0x40,TEAM)
q(PC+0x138,PLAYERDATA);i(PLAYERDATA+0xf0,0);q(PC+0x50,ADV)
q(OPEN+0x10,MATCH);q(OPEN+0x28,ADV);q(OPEN+0x30,SYS);q(OPEN+0x18,LIVE)
q(RANDOM,GCLASS);q(WIN+0xf8,ORIGINAL);q(WIN+0x100,EXISTINGTEXTS);q(WIN+0x120,ICONS)
def lst(p,a,values):
 q(p+0x10,a);i(p+0x18,len(values));q(a+0x18,max(32,len(values)))
 for j,x in enumerate(values):q(a+0x20+j*8,x)
def values(p):return [rq(rq(p+0x10)+0x20+j*8) for j in range(ri(p+0x18))]
def fixtures():
 state.update(selected=False,empty=False,prepared=0,created=[],destroyed=[],next=fresh_alloc)
 lst(SOURCELIST,SOURCEARR,[HEAP+0x100000+j*0x100 for j in range(8)]);q(ADV+0x30,SOURCELIST)
 lst(ADVLIST,ADVARR,[HEAP+0x110000+j*0x100 for j in range(4)]);q(CAND+0x10,ADVLIST);q(CAND+0x18,0)
 lst(OLDLIST,OLDARR,[HEAP+0x120000+j*0x100 for j in range(4)]);q(OLDREC+0x10,OLDLIST);i(OLDREC+0x18,-1)
 lst(LIVE,LIVEARR,[OLDREC,OTHERREC]);lst(GROUPS,GA,[GROUP]);i(MAN+0x68,0)
 oldicons=[HEAP+0x130000+j*0x200 for j in range(4)]
 lst(ICONS,ICONARR,oldicons)
 for icon in oldicons:q(icon+0xd8,CALLBACK)
 q(MAN+0x50,GROUPS);q(SYS+0x38,RANDOM)
fixtures()
def clone_object():
 obj=r(UC_X86_REG_RCX);dest=state['next'];state['next']+=0x400
 size=(0x20+rq(obj+0x18)*8) if obj in [SOURCEARR,ICONARR] else 0x20
 u.mem_write(dest,bytes(u.mem_read(obj,size)));ret(dest)
mock(0x221d170,clone_object);mock(0x819420,clone_object)
def allocate():
 ret(NEWGEN if r(UC_X86_REG_RCX)==GCLASS else ACTION)
mock(0x2ea530,allocate)
mock(m['normal_generator_ctor_rva'],lambda:ret())
def initialize_normal():
 assert r(UC_X86_REG_RCX)==NEWGEN
 lst(NEWPOOL,NEWPOOLARR,[] if state['empty'] else [HEAP+0x140000+j*0x100 for j in range(8)])
 q(NEWGEN+0x38,NEWPOOL);ret()
mock(m['normal_generator_init_rva'],initialize_normal)
def selected():
 assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(OPEN,PC)
 ret(int(state['selected']))
mock(0x1c02a50,selected);mock(0x1bfe9d0,lambda:ret(CAND))
def array_clear():
 array=r(UC_X86_REG_RCX);start=r(UC_X86_REG_RDX);count=r(UC_X86_REG_R8)
 u.mem_write(array+0x20+start*8,bytes(count*8));ret()
mock(0x21db5e0,array_clear)
def prepare():
 assert r(UC_X86_REG_RCX)==OPEN and r(UC_X86_REG_RDX)==PC
 pool=r(UC_X86_REG_R8);assert pool!=SOURCELIST and values(pool)==values(SOURCELIST)
 assert rq(pool+0x10)!=SOURCEARR
 assert r(UC_X86_REG_R9)==NEWPOOL and ri(r(UC_X86_REG_RSP)+0x28)==4
 assert ri(ADVLIST+0x18)==ri(GROUPS+0x18)==0
 assert rq(CAND+0x18)==0 and ri(MAN+0x68)==0
 state['prepared']+=1
 lst(ADVLIST,ADVARR,[HEAP+0x150000+j*0x100 for j in range(4)])
 lst(GROUPS,GA,[GROUP]);ret()
mock(0x1c036a0,prepare)
def generate():
 assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(OPEN,PC)
 assert state['prepared']==1
 lst(NEWLIST,NEWARR,[HEAP+0x160000+j*0x100 for j in range(4)])
 q(NEWREC+0x10,NEWLIST);i(NEWREC+0x18,-1)
 q(LIVEARR+0x20+ri(LIVE+0x18)*8,NEWREC);i(LIVE+0x18,ri(LIVE+0x18)+1);ret()
mock(0x1c02340,generate)
mock(0x1910290,lambda:ret(UI))
def destroy_icon():
 assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX))==(UI,WIN)
 state['destroyed'].append(r(UC_X86_REG_R8));ret()
mock(0x18d4980,destroy_icon)
def create_icon():
 assert r(UC_X86_REG_RCX)==WIN
 data=r(UC_X86_REG_RDX);assert data in values(NEWLIST)
 icon=HEAP+0x170000+len(state['created'])*0x200
 state['created'].append((icon,data));q(icon+0x138,data)
 count=ri(ICONS+0x18);q(ICONARR+0x20+8*count,icon);i(ICONS+0x18,count+1);ret(icon)
mock(0x19002d0,create_icon)
def bind_any():
 target=r(UC_X86_REG_RCX);handler=r(UC_X86_REG_RDX)
 if target==BUTTON:delegate.append(handler)
 else:assert handler==CALLBACK
 q(target+0xd8,handler);ret()
mock(0x18dcd40,bind_any);mock(0x1900060,lambda:ret())
mock(F['reset_original']-BASE,lambda:ret())
# The original UI fixture's Action constructor, text lookup, metadata init,
# handles, cloning and cleanup remain; these are the same native API calls.
if '--old-control' in sys.argv:
 run('setup');assert rq(D)==0 and rq(D+8)==0 and not delegate
 print('Confirmed: old installed helper rejects the real MatchClient field layout and creates no button.')
 raise SystemExit(0)
run('setup');run('update')
assert rq(D)==MED and rq(D+8)==BUTTON and labels[-1]=='Reroll (1)'
assert enabled[-1]==1 and len(delegate)==1
run('setup');assert len(delegate)==1
source=values(SOURCELIST);opponent=rq(LIVEARR+0x28)
run('clicked')
assert ri(D+36)==1 and ri(D+32)==0 and state['prepared']==1
assert values(SOURCELIST)==source
assert values(LIVE)==[NEWREC,opponent] and rq(LIVEARR+0x30)==0
assert len(state['created'])==4 and len(state['destroyed'])==4
assert [rq(icon+0x138) for icon in values(ICONS)]==values(NEWLIST)
assert all(rq(icon+0xd8)==CALLBACK for icon in values(ICONS))
assert labels[-1]=='Reroll (0)' and enabled[-1]==0
run('clicked');assert state['prepared']==1
# New-game reset restores the opening allowance, not reinforcement usage.
i(MAN+0x30,7);run('reset',OPEN);assert ri(D+36)==0 and ri(MAN+0x30)==7
fixtures();state['selected']=True;run('clicked');assert state['prepared']==0 and ri(D+36)==0
state['selected']=False;state['empty']=True;before=values(LIVE);run('clicked')
assert state['prepared']==0 and ri(D+36)==0 and ri(D+32)==0 and values(LIVE)==before
state['empty']=False
for gm,mm,enemy in [(0,0,False),(3,1,False),(3,0,True)]:
 i(INFO+0x58,gm);i(INFO+0x5c,mm);q(PC+0x140,TEAM+0x200 if enemy else TEAM)
 run('clicked');assert state['prepared']==0
i(INFO+0x58,3);i(INFO+0x5c,0);q(PC+0x140,TEAM)
i(D+32,1);run('exception_cleanup',0);assert ri(D+32)==0
run('cleanup');assert rq(D)==rq(D+8)==rq(D+16)==0
# Execute the scoped popup guard, passing through unrelated windows and callbacks.
POPCLASS=HEAP+0x1c0000;POPNAME=HEAP+0x1c1000;POPNS=HEAP+0x1c2000
SCENECLASS=HEAP+0x1c3000;STATIC=HEAP+0x1c4000;SCENE=HEAP+0x1c5000
q(POPCLASS+0x10,POPNAME);q(POPCLASS+0x18,POPNS)
q(BASE+m['battle_scene_slot_rva'],SCENECLASS);q(SCENECLASS+0xb8,STATIC);q(STATIC,SCENE);q(SCENE+0x40,CLIENT)
q(PC+0x130,MATCH);q(PC+0x140,TEAM);q(MATCH+0x88,PLAY);q(PLAY+0x40,TEAM)
mock(m['popup_type_lookup_rva'],lambda:ret(POPCLASS))
forward=[]
def original_popup():
 forward.append((r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8),r(UC_X86_REG_R9),rq(r(UC_X86_REG_RSP)+0x28)))
 ret(123)
mock(m['popup_functions']['original']['rva'],original_popup)
F['popup_guard']=BASE+m['popup_functions']['guard']['rva']
# The run helper clears the stack; set the fifth argument in a hook at wrapper entry.
fifth=[0]
def popup_enter():
 q(r(UC_X86_REG_RSP)+0x28,fifth[0])
 # Allow the real wrapper to execute; a one-shot hook is used below.
entry=F['popup_guard']
def fifth_hook(uc,address,size,user):
 if address==entry:popup_enter()
hook=u.hook_add(UC_HOOK_CODE,fifth_hook)
cases=0
for name,ns,gm,mm,callback,expect in [
 ('DurabilityWindow','GameRiver.Client',3,0,0,False),
 ('DurabilityWindow','GameRiver.Client',3,1,0,True),
 ('DurabilityWindow','GameRiver.Client',0,0,0,True),
 ('AnotherWindow','GameRiver.Client',3,0,0,True),
 ('DurabilityWindowExtra','GameRiver.Client',3,0,0,True),
 ('DurabilityWindow','Other.Namespace',3,0,0,True),
 ('DurabilityWindow','GameRiver.Client',3,0,456,True)]:
 u.mem_write(POPNAME,name.encode()+bytes(40-len(name)));u.mem_write(POPNS,ns.encode()+bytes(40-len(ns)))
 i(INFO+0x58,gm);i(INFO+0x5c,mm);fifth[0]=callback;before=len(forward)
 run('popup_guard',MED,TYPE)
 assert (len(forward)>before)==expect,(name,ns,gm,mm,callback)
 if expect:assert forward[-1][0:2]==(MED,TYPE) and forward[-1][4]==callback
 cases+=1
u.hook_del(hook)
report=dict(passed=True,real_local_player_getter_executed=True,wrong_factory_field_sentinel_verified=True,solo_popup_guard_cases=cases,coop_popup_preserved=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),ASLR_base=hex(BASE),
 opening_button_clone_label_and_callback_verified=True,one_opening_reroll_enforced=True,
 selected_and_exhausted_choices_rejected=True,new_game_resets_opening_only=True,
 pending_human_choice_record_replaced_without_duplicates=True,opponent_record_unchanged=True,
 input_army_pool_copied_and_preserved=True,all_four_visible_cards_and_click_handlers_rebuilt=True,
 stock_generator_and_pairing_calls_verified=True,empty_generation_does_not_consume_allowance=True,
 other_modes_and_opponent_rejected=True,exception_busy_cleanup_and_ui_handle_cleanup_passed=True,
 native_helpers_ABI_preserved=True,
 limitations='Actual patch helpers execute in a CPU emulator. Unity UI, object cloning, metadata and native normal-generator/stock pairing boundaries are mocked; in-game officer randomness, rendering and interaction remain untested.')
(R/('opening-native-original-base.json' if '--original-base' in sys.argv else 'opening-native-aslr.json')).write_text(json.dumps(report,indent=2),encoding='utf8')
print(json.dumps(report,indent=2))
