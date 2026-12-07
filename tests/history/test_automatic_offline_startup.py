from pathlib import Path
import json,sys,struct,hashlib
P=Path.cwd();sys.path.insert(0,'python-libs');import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-automatic-offline-startup.json').read_text());R=Path(m['run']);b=Path(m['files'][0]['staged']).read_bytes();p=pefile.PE(data=b,fast_load=True);BASE=0x1a0000000 if '--aslr' in sys.argv else p.OPTIONAL_HEADER.ImageBase
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,p.OPTIONAL_HEADER.SizeOfImage)
for s in p.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
H=0x1000000;STACK=0x2000000;END=0x3000000;u.mem_map(H,0x40000);u.mem_map(STACK,0x10000);u.mem_map(END,0x1000)
CO=H;MED=H+0x1000;WIN=H+0x2000;GAME=H+0x3000;CLS=H+0x4000;STATIC=H+0x5000;MSG1=H+0x6000;MSG2=H+0x7000;FACADE=H+0x8000;VCLASS=H+0x9000;OFFNOTICE=H+0xa000;ENTERNOTICE=H+0xb000;DELEGATE=H+0xc000;CALLBACK=END+0x100;NOTIFY=END+0x200
q=lambda at,x:u.mem_write(at,struct.pack('<Q',x));i=lambda at,x:u.mem_write(at,struct.pack('<i',x));rq=lambda at:struct.unpack('<Q',u.mem_read(at,8))[0];ri=lambda at:struct.unpack('<i',u.mem_read(at,4))[0];reg=lambda rr:u.reg_read(rr)
c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
for r,n in [(0x1a99ef0,256),(0x1a93ec0,96),(0x1922a00,368),(0x1a93e00,192),(0x1922cb0,176)]:
 for z in c.disasm(p.get_data(r,n),BASE+r):
  for op in z.operands:
   if op.type!=capstone.CS_OP_MEM or op.mem.base!=capstone.x86.X86_REG_RIP:continue
   adr=z.address+z.size+op.mem.disp
   if z.mnemonic=='cmp' and z.op_str.startswith('byte ptr'):u.mem_write(adr,b'\x01')
   elif z.mnemonic=='mov' and op.size==8:q(adr,CLS)
q(CLS+0xb8,STATIC);i(CLS+0xe0,1);q(STATIC,GAME);q(STATIC+0xd0,OFFNOTICE);q(STATIC+0xc8,ENTERNOTICE)
q(FACADE,VCLASS);q(VCLASS+0x338,NOTIFY);q(VCLASS+0x340,0);q(CO+0x20,MED);q(MED+0x28,WIN)
q(DELEGATE+0x18,CALLBACK);q(DELEGATE+0x28,0);q(DELEGATE+0x40,GAME)
state={}
def ret(v=0):
 u.reg_write(UC_X86_REG_RAX,v);sp=reg(UC_X86_REG_RSP);u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
def hook(uc,at,size,user):
 if at==END:uc.emu_stop();return
 r=at-BASE
 if r in [0x1a93660,0x1a937d0,0x1a93750,0x1a93920,0x184c5e0]:state['network'].append(hex(r));ret();return
 if r==0x2ea360:
  x=state['alloc'];state['alloc']+=0x200;q(x,CLS);ret(x);return
 if r in [0x318510,0x305160,0x3177a0,0x39f820,0x1840290,0x1a4b180]:ret();return
 if r==0x180bf40:state['events'].append('unregister_online_proxies');ret();return
 if r==0x1a53870:state['events'].append('unregister_online_commands');ret();return
 if r==0x14240a0:
  caller=rq(reg(UC_X86_REG_RSP))-BASE
  assert caller in [0x1922ac1,0x1922ada];ret(MSG1 if caller==0x1922ac1 else MSG2);return
 if r==0x1b9ca20:ret(FACADE);return
 if r==0x2d91500:state['events'].append('stop_countdown');ret();return
 if r==0x18d88c0:
  assert reg(UC_X86_REG_RCX)==WIN;assert u.mem_read(GAME+0x38,1)==b'\x01';state['events'].append('close_login');ret();return
 if at==NOTIFY:
  assert reg(UC_X86_REG_RCX)==FACADE;note=reg(UC_X86_REG_RDX);assert note in [OFFNOTICE,ENTERNOTICE]
  state['events'].append('offline_notification' if note==OFFNOTICE else 'enter_notification');ret();return
 if at==CALLBACK:state['callbacks']+=1;ret();return
 if r in [0x318720,0x318710]:raise AssertionError(('unexpected native exception',hex(r)))
u.hook_add(UC_HOOK_CODE,hook);NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
def run():
 sp=STACK+0xf008;q(sp,END);u.reg_write(UC_X86_REG_RSP,sp);u.reg_write(UC_X86_REG_RCX,CO)
 for j,rr in enumerate(NV):u.reg_write(rr,0xabc000+j)
 u.emu_start(BASE+0x1a99ef0,END+1,count=50000);assert reg(UC_X86_REG_RIP)==END and reg(UC_X86_REG_RSP)==sp+8
 assert all(reg(rr)==0xabc000+j for j,rr in enumerate(NV));return reg(UC_X86_REG_RAX)&255
edit=m['edits'][0]
def reset(countdown=False,listeners=False):
 state.clear();state.update(events=[],network=[],alloc=H+0x10000,callbacks=0);i(CO+0x10,0);q(CO+0x18,0);q(MED+0x40,H+0x18000 if countdown else 0)
 u.mem_write(GAME+0x38,b'\x00');u.mem_write(MSG1+0x50,b'\x00');u.mem_write(MSG2+0x18,b'\x00');q(GAME+0x18,DELEGATE if listeners else 0);q(GAME+0x20,DELEGATE if listeners else 0)
# Control reproduces normal startup's server-check call.
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['before']));reset();assert run()==1 and run()==1 and run()==0;assert state['network']==['0x1a93660']
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['after']));u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+5)
cases=0
for countdown in [False,True]:
 for listeners in [False,True]:
  reset(countdown,listeners);assert run()==1 and run()==1 and run()==0
  assert not state['network'];assert state['events']==['unregister_online_proxies','unregister_online_commands','offline_notification']+(['stop_countdown'] if countdown else [])+['close_login','enter_notification']
  assert u.mem_read(GAME+0x38,1)==u.mem_read(MSG1+0x50,1)==u.mem_read(MSG2+0x18,1)==b'\x01'
  assert state['callbacks']==(2 if listeners else 0);assert ri(CO+0x10)==-1;cases+=1
sha=lambda path:hashlib.sha256(Path(path).read_bytes()).hexdigest();assert sha(m['files'][0]['source'])==sha(m['files'][0]['backup'])==m['files'][0]['original_sha256'];assert all(sha(path)==h for path,h in m['preserved_files'].items())
rev=bytearray(b);rev[edit['offset']:edit['offset']+5]=bytes.fromhex(edit['before']);assert rev==Path(m['files'][0]['backup']).read_bytes()
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),base=hex(BASE),normal_startup_server_check_reproduced=True,full_native_login_coroutine_executed=True,native_offline_switch_and_menu_entry_executed=True,cases=cases,game_and_both_message_centers_set_offline=True,online_proxies_and_commands_unregistered=True,normal_server_check_and_login_not_invoked=True,login_window_closed_and_enter_notification_sent=True,countdown_and_event_listener_variants_passed=True,stack_and_nonvolatile_registers_preserved=True,only_single_call_target_changed=True,limitations='CPU emulation runs native startup/offline/menu control flow. Metadata, allocation, UI closing, proxy-unregistration internals and notification handling are mocked; no real network capture or gameplay test performed.')
(R/('native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
