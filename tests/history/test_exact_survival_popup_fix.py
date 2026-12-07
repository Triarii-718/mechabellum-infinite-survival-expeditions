from pathlib import Path
import json,sys,struct,hashlib
P=Path.cwd();sys.path.insert(0,'python-libs');import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-survival-rules-popup-fix.json').read_text());R=Path(m['run']);b=Path(m['files'][0]['staged']).read_bytes();p=pefile.PE(data=b,fast_load=True);BASE=0x1a0000000 if '--aslr' in sys.argv else p.OPTIONAL_HEADER.ImageBase
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,p.OPTIONAL_HEADER.SizeOfImage)
for s in p.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
H=0x1000000;STACK=0x2000000;END=0x3000000;u.mem_map(H,0x10000);u.mem_map(STACK,0x10000);u.mem_map(END,0x1000)
CTRL=H;MATCH=H+0x1000;INFO=H+0x2000;DIFF=H+0x3000;MANAGER=H+0x4000
q=lambda at,x:u.mem_write(at,struct.pack('<Q',x));i=lambda at,x:u.mem_write(at,struct.pack('<i',x));reg=lambda rr:u.reg_read(rr);rq=lambda at:struct.unpack('<Q',u.mem_read(at,8))[0]
q(CTRL+0x70,MATCH);q(MATCH+0x30,INFO);q(CTRL+0x38,DIFF)
c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
z=next(c.disasm(p.get_data(0x16ebce6,15),BASE+0x16ebce6));flag=z.address+z.size+z.operands[0].mem.disp;u.mem_write(flag,b'\x01');q(BASE+0x3e8b0a8,0x12345678)
shows=[]
def ret(x=0):
 u.reg_write(UC_X86_REG_RAX,x);sp=reg(UC_X86_REG_RSP);u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
def hook(uc,at,size,user):
 if at==END:uc.emu_stop();return
 if at==BASE+0x2c00:ret(MANAGER);return
 if at==BASE+0xa09a70:
  assert reg(UC_X86_REG_RCX)==MANAGER and reg(UC_X86_REG_EDX)==1 and reg(UC_X86_REG_R8)==0x12345678
  shows.append(True);ret();return
 if at==BASE+0x318720:raise AssertionError('unexpected native null exception')
u.hook_add(UC_HOOK_CODE,hook);NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
def run(round,mode,mm,durability):
 i(MATCH+0x64,round);i(INFO+0x58,mode);i(INFO+0x5c,mm);u.mem_write(DIFF+0x48,bytes([durability]));sp=STACK+0xf008;q(sp,END);u.reg_write(UC_X86_REG_RSP,sp);u.reg_write(UC_X86_REG_RCX,CTRL)
 for j,rr in enumerate(NV):u.reg_write(rr,0xabc000+j)
 before=len(shows);u.emu_start(BASE+0x16ebce0,END+1,count=20000)
 assert reg(UC_X86_REG_RIP)==END and reg(UC_X86_REG_RSP)==sp+8
 assert all(reg(rr)==0xabc000+j for j,rr in enumerate(NV));return len(shows)-before
edit=next(e for e in m['edits'] if e['rva']==0x16ebd1c)
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['before']));assert run(1,3,0,True)==1,'Old direct typed path should reproduce popup';u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['after']));u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+5)
cases=0
for difficulty in range(1,9):
 for round in range(1,101):
  assert run(round,3,0,difficulty!=1)==0;(cases:=cases+1)
controls=0
for mode,mm in [(3,1),(0,0),(1,0),(3,2)]:
 for round in [1,2,9,99]:
  for dur in [False,True]:assert run(round,mode,mm,dur)==int(round==1 and dur);controls+=1
assert p.get_data(0x18d6170,5)==bytes.fromhex('4053555657');assert p.get_data(0x16ebd59,5)==bytes.fromhex('e912dd31ff')
sha=lambda path:hashlib.sha256(Path(path).read_bytes()).hexdigest();assert all(sha(f['source'])==sha(f['backup'])==f['original_sha256'] for f in m['files']);assert all(sha(path)==h for path,h in m['preserved_files'].items())
rev=bytearray(b)
for e in reversed(m['edits']):at=e['offset'];rev[at:at+len(bytes.fromhex(e['before']))]=bytes.fromhex(e['before'])
assert rev==Path(m['files'][0]['backup']).read_bytes()
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),base=hex(BASE),old_bug_reproduced_on_actual_typed_popup_path=True,actual_survival_round_finished_handler_executed=True,solo_round_difficulty_cases=cases,coop_and_other_mode_controls=controls,unrelated_ui_overload_restored=True,all_other_native_bytes_and_game_files_preserved=True,stack_and_nonvolatile_registers_preserved=True,limitations='CPU emulation executes the real Survival handler, stock first-round check and new predicate; UI singleton access and typed window creation are mocked. Rendering not tested in game.')
(R/('native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
