"""Execute staged x64 code with mocked Unity/game boundaries, including ABI.

Mocks validate routing/state, not the behavior of Unity's renderer or RNG.
"""
from pathlib import Path
import sys,json,struct,hashlib
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((OUT/'latest-solo-survival-rerolls.json').read_text())
b=Path(sys.argv[1] if len(sys.argv)>1 else m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b,fast_load=True)
BASE=0x1a0000000 # Deliberately different from preferred base (ASLR test).
D=BASE+m['data_rva'];F={n:BASE+v['rva'] for n,v in m['functions'].items()}
F['native_check']=BASE+0x1d0f7d0
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
HEAP=0x100000;u.mem_map(HEAP,0x300000);STACK=0x500000;u.mem_map(STACK,0x10000)
END=0x600000;u.mem_map(END,0x1000);u.mem_write(END,b'\xc3')
def q(at,v):u.mem_write(at,struct.pack('<Q',v))
def i(at,v):u.mem_write(at,struct.pack('<i',v))
def rq(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
def ri(at):return struct.unpack('<i',u.mem_read(at,4))[0]
def r(reg):return u.reg_read(reg)
def result(v=0):u.reg_write(UC_X86_REG_RAX,v)
def ret(v=0):
 result(v);sp=r(UC_X86_REG_RSP);ip=rq(sp);u.reg_write(UC_X86_REG_RSP,sp+8);u.reg_write(UC_X86_REG_RIP,ip)
PC=HEAP;MATCH=HEAP+0x1000;INFO=HEAP+0x2000;MAN=HEAP+0x3000
GROUPS=HEAP+0x4000;GA=HEAP+0x5000;GROUP=HEAP+0x6000;ITEMS=HEAP+0x7000
RANDOM=HEAP+0x8000;KLASS=HEAP+0x9000;SYS=HEAP+0xa000;EVENT=HEAP+0xb000
MED=HEAP+0xc000;WIN=HEAP+0xd000;BUTTON=HEAP+0xe000;ORIGINAL=HEAP+0xf000
GO=HEAP+0x10000;TRANSFORM=HEAP+0x11000;PARENT=HEAP+0x12000
TEXTS=HEAP+0x13000;TEXT1=HEAP+0x14000;TEXT2=HEAP+0x15000
EXISTINGTEXTS=HEAP+0x16000;TYPE=HEAP+0x17000;METHOD=HEAP+0x18000
ACTION=HEAP+0x19000;PAD=HEAP+0x1a000;PROB=HEAP+0x1b000
NEWGROUP=HEAP+0x1c000;NEWITEMS=HEAP+0x1d000;STRING=HEAP+0x1e000
ORIGINALMETHOD=HEAP+0x1f000
stats={};labels=[];active=[];enabled=[];calls=[];handles=[];position=[];delegate=[];generators=[]
q(PC+0x130,MATCH);q(PC+0x168,MAN);q(MATCH+0x30,INFO);i(MATCH+0x64,7)
i(INFO+0x58,3);i(INFO+0x5c,0);q(MAN+0x20,MATCH);q(MAN+0x50,GROUPS)
q(GROUPS+0x10,GA);i(GROUPS+0x18,2);q(GA+0x18,2);q(GA+0x20,GROUP);q(GA+0x28,GROUP)
q(GROUP+0x10,ITEMS);i(GROUP+0x18,4);q(ITEMS+0x18,4)
q(RANDOM,KLASS);q(RANDOM+0x10,MATCH);q(SYS+0x38,RANDOM);q(PC+0x218,SYS);q(PC+0x228,EVENT)
q(KLASS+0x198,BASE+0x3a4020);q(KLASS+0x1a0,METHOD)
q(MED+0x40,PC);q(MED+0x28,WIN);u.mem_write(MED+0x48,b'\1');q(WIN+0xe0,ORIGINAL)
q(WIN+0x118,EXISTINGTEXTS);q(EXISTINGTEXTS+0x18,1);q(EXISTINGTEXTS+0x20,TEXT1)
q(TEXT1,KLASS);q(TEXTS+0x18,2);q(TEXTS+0x20,TEXT1);q(TEXTS+0x28,TEXT2)
action_token=struct.unpack('<Q',pe.get_data(m['action_type_rva'],8))[0]
hide_token=struct.unpack('<Q',pe.get_data(m['hide_method_rva'],8))[0]
assert hide_token==0x6000a639 # Exact unresolved reference in the user's dump.
q(BASE+m['action_type_rva'],action_token);q(BASE+m['hide_method_rva'],hide_token)
q(ORIGINALMETHOD,BASE+0x1aa8550);q(ORIGINALMETHOD+8,BASE+0x1aa8550)
q(BASE+m['pad_type_rva'],TYPE+0x100)
q(NEWGROUP+0x10,NEWITEMS);i(NEWGROUP+0x18,4);q(NEWITEMS+0x18,4)
for j in range(4):q(NEWITEMS+0x20+j*8,HEAP+0x22000+j*0x100)
q(BASE+0x40b39c0,0) # unused page-safe native metadata globals are zeroed.
M={}
def mock(rva,fn):M[BASE+rva]=fn
def constant(rva,v):mock(rva,lambda:ret(v))
def unity_transform():assert r(UC_X86_REG_RCX) in [ORIGINAL,BUTTON];ret(TRANSFORM)
mock(0x2d7ee00,unity_transform)
constant(0x2da8e20,PARENT)
def clone():
 assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8))==(ORIGINAL,PARENT,0)
 ret(BUTTON)
mock(0x2d9a2f0,clone)
def handle():handles.append(r(UC_X86_REG_RCX));ret(len(handles))
mock(0x304e50,handle)
def pos():position.append(r(UC_X86_REG_RDX));ret()
mock(0x2da1910,pos)
constant(0x291280,TYPE);constant(0x3059c0,TYPE)
constant(0x2d7ed50,GO);constant(0x2d81300,TEXTS)
mock(0x2ea530,lambda:ret(PAD if r(UC_X86_REG_RCX)==TYPE+0x100 else ACTION))
mock(0x317970,lambda:ret()) # IL2CPP write barrier, a no-op for mock memory.
mock(0x3179a0,lambda:ret(0)) # Instance method flag helper.
def bind():assert r(UC_X86_REG_RCX)==BUTTON;delegate.append(r(UC_X86_REG_RDX));ret()
mock(0x18de120,bind)
constant(0x2d9b200,1)
def set_active():active.append(r(UC_X86_REG_RDX));ret()
mock(0x2d81da0,set_active)
def interactable():enabled.append(r(UC_X86_REG_RDX));ret()
mock(0x18defd0,interactable)
def string_new():
 p=r(UC_X86_REG_RCX);s=bytearray()
 while u.mem_read(p+len(s),1)!=b'\0':s.extend(u.mem_read(p+len(s),1))
 labels.append(s.decode('ascii'));ret(STRING)
mock(0x305780,string_new)
def text():assert r(UC_X86_REG_RDX)==STRING;ret()
mock(0x18c55f0,text)
initialized=[]
def initialize_metadata():
 at=r(UC_X86_REG_RCX)
 if at==BASE+m['action_type_rva']:q(at,TYPE);initialized.append('Action type')
 elif at==BASE+m['hide_method_rva']:q(at,ORIGINALMETHOD);initialized.append('callback MethodInfo')
 elif at==BASE+m['pad_type_rva']:q(at,TYPE+0x100)
 ret()
mock(0x3186e0,initialize_metadata)
mock(0x1d0b9e0,lambda:ret())
constant(0x1d2c090,PROB)
def generate(kind):
 assert r(UC_X86_REG_RCX)==RANDOM
 if kind=='regular':assert r(UC_X86_REG_RDX)==PROB and r(UC_X86_REG_R8)==7
 else:assert r(UC_X86_REG_RDX)==7
 generators.append(kind);ret(NEWGROUP)
mock(0x1d2ac10,lambda:generate('regular'));mock(0x1d2aee0,lambda:generate('unit'))
def replace():
 assert r(UC_X86_REG_RCX)==MAN and r(UC_X86_REG_RDX)==NEWGROUP
 assert ri(MAN+0x68)==expected_progress
 q(GROUP+0x10,NEWITEMS);i(GROUP+0x18,4);ret()
mock(0x1d27b80,replace)
mock(0x12830c0,lambda:ret());mock(0x1d27c80,lambda:ret());mock(0x1d3fb10,lambda:ret())
mock(0x1aa93d0,lambda:ret()) # Test callback's redraw invocation separately.
mock(0x304e30,lambda:ret());mock(0x2d98f30,lambda:ret())
for tr in m['original_trampolines'].values():mock(tr,lambda:ret(123))
# Execute the actual native PAP.Check and PAP.Perform bodies. Only the generic
# action-center lookup is represented by this test adapter; validation is real.
CHECK_RESULT=HEAP+0x24000
ADAPTER=HEAP+0x25000
adapter=bytes(Ks(KS_ARCH_X86,KS_MODE_64).asm(f'''
 sub rsp,0x38; mov [rsp+0x28],rcx; mov [rsp+0x30],rdx;
 mov r8,rdx; mov rdx,rcx; xor ecx,ecx; lea r9,[rsp+0x20];
 mov rax,{BASE+0x1d0f7d0}; call rax;
 cmp dword ptr [rsp+0x20],0; jne failed;
 mov rdx,[rsp+0x28]; mov r8,[rsp+0x30]; xor ecx,ecx; xor r9d,r9d;
 mov rax,{BASE+0x1d0f810}; call rax; mov eax,1; jmp done;
 failed: xor eax,eax;
 done: add rsp,0x38; ret;
''',addr=ADAPTER)[0]);u.mem_write(ADAPTER,adapter)
def action_sync():
 assert r(UC_X86_REG_RCX)==PC and r(UC_X86_REG_RDX)==PAD
 u.reg_write(UC_X86_REG_RIP,ADAPTER)
mock(0x1c06330,action_sync)
def on_code(uc,at,size,_):
 if at==END:uc.emu_stop();return
 if at in M:
  assert r(UC_X86_REG_RSP)%16==8,('ABI alignment',hex(at),hex(r(UC_X86_REG_RSP)))
  calls.append(at-BASE);M[at]()
u.hook_add(UC_HOOK_CODE,on_code)
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
cases=[];expected_progress=0
def run(n,rcx=MED,rdx=0,rax=0,r8=0,r9=0):
 sp=STACK+0xf008;q(sp,END);u.reg_write(UC_X86_REG_RSP,sp)
 for j,reg in enumerate(NV):u.reg_write(reg,0xaabbcc00+j)
 for reg,v in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_RAX,rax),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,r9)]:u.reg_write(reg,v)
 u.emu_start(F[n],0,count=200000)
 assert r(UC_X86_REG_RIP)==END,(n,hex(r(UC_X86_REG_RIP)))
 assert r(UC_X86_REG_RSP)==sp+8
 for j,reg in enumerate(NV):assert r(reg)==0xaabbcc00+j,(n,reg)
 return r(UC_X86_REG_RAX)

# Reproduce InvalidAction with the actual Match owner layout. The earlier
# fixture incorrectly stored a PlayerController here and missed the bug.
rejected_pe=pefile.PE(data=Path(m['files'][0]['backup']).read_bytes(),fast_load=True)
fixed_can=pe.get_data(m['functions']['can_wrap']['rva'],0x600)
u.mem_write(F['can_wrap'],rejected_pe.get_data(m['functions']['can_wrap']['rva'],0x600))
can_tr=m['original_trampolines']['can_wrap']
mock(can_tr,lambda:ret(0)) # Original Survival allowance is zero.
run('native_check',0,PC,r8=PAD,r9=CHECK_RESULT)
assert ri(CHECK_RESULT)==6 # InvalidAction, exactly as the user's log reports.
u.mem_write(F['can_wrap'],fixed_can);u.ctl_remove_cache(F['can_wrap'],F['can_wrap']+0x600)
run('native_check',0,PC,r8=PAD,r9=CHECK_RESULT);assert ri(CHECK_RESULT)==0
mock(can_tr,lambda:ret(123))
# Guards and exact allowance, including co-op/normal fallthrough.
for gm,mm in [(3,0),(3,1),(0,0),(1,0),(2,0),(4,0)]:
 i(INFO+0x58,gm);i(INFO+0x5c,mm)
 assert run('solo',PC)==(MAN if (gm,mm)==(3,0) else 0)
 for used in [0,1,999,1000,1001]:
  i(MAN+0x30,used)
  assert run('can_wrap',MAN)==(int(used<1000) if (gm,mm)==(3,0) else 123)
  assert run('max_wrap',MAN)==(1000 if (gm,mm)==(3,0) else 123)
  cases.append({'mode':[gm,mm],'used':used})
i(INFO+0x58,3);i(INFO+0x5c,0);i(MAN+0x30,0)
for progress in [-1,0,1,2,1000]:
 i(MAN+0x68,progress);assert run('current',MAN)==(GROUP if progress in [0,1] else 0)
i(MAN+0x68,0)
# Reproduce the original crash from the actual unresolved metadata value, then
# execute the fixed code from exactly the same initial state.
crash_fixture=Path(m['pre_reroll_backup']).parents[1]/'staged/GameAssembly.dll'
assert hashlib.sha256(crash_fixture.read_bytes()).hexdigest()=='6a9e6b08fde1c1ed0de1be046d6c6b7bdc25b88fb3f9b4615514b75409ecdfe3'
badpe=pefile.PE(data=crash_fixture.read_bytes(),fast_load=True)
old_setup=badpe.get_data(m['functions']['setup']['rva'],0x600)
fixed_setup=pe.get_data(m['functions']['setup']['rva'],0x600)
u.mem_write(F['setup'],old_setup)
try:
 run('setup')
 raise AssertionError('Original code failed to reproduce the crash')
except UcError:
 assert r(UC_X86_REG_RDX)==hide_token and r(UC_X86_REG_RAX)==0
 assert r(UC_X86_REG_RIP)==BASE+0x472d3c9
u.mem_write(D,b'\0'*0x158);handles.clear();delegate.clear();position.clear()
q(BASE+m['action_type_rva'],action_token);q(BASE+m['hide_method_rva'],hide_token)
u.mem_write(F['setup'],fixed_setup)
u.ctl_remove_cache(F['setup'],F['setup']+0x600)
run('setup');assert delegate==[ACTION]
assert initialized==['Action type','callback MethodInfo']
assert rq(ACTION+0x10)==F['clicked'] and rq(ACTION+0x18)==F['clicked']
assert rq(ACTION+0x20)==MED and rq(ACTION+0x40)==MED
assert len(handles)==2 and ri(D+44)==1
run('setup');assert delegate==[ACTION] # Idempotent UI registration.
run('update');assert labels[-1]=='Reroll (1000)' and active[-1]==1 and enabled[-1]==1
for used in [1,9,10,99,100,999,1000]:
 i(MAN+0x30,used);run('update');assert labels[-1]==f'Reroll ({1000-used})'
 assert enabled[-1]==int(used<1000)
u.mem_write(MED+0x48,b'\0');run('update');assert active[-1]==0
u.mem_write(MED+0x48,b'\1');i(MAN+0x68,2);run('update');assert active[-1]==0
i(MAN+0x68,0);i(MAN+0x30,0)
# A rejected action must not pretend to refresh the cards.
redraw_count=calls.count(0x1aa93d0)
mock(0x1c06330,lambda:ret(0));run('clicked')
assert ri(MAN+0x30)==0 and len(generators)==0
assert calls.count(0x1aa93d0)==redraw_count and ri(D+32)==0
mock(0x1c06330,action_sync)
# 1000 actual callback invocations: real native counter increment & dispatch;
# depleted callback is a no-op. Choice progress stays unchanged throughout.
for used in range(1000):
 run('clicked');assert ri(MAN+0x30)==used+1
 assert ri(MAN+0x68)==0
assert len(generators)==1000 and set(generators)=={'regular'}
run('clicked');assert ri(MAN+0x30)==1000 and len(generators)==1000
run('native_check',0,PC,r8=PAD,r9=CHECK_RESULT);assert ri(CHECK_RESULT)==6
# Native OnEnterDeployment resets current usage; new round can reroll again.
reset=BASE+0x1d27a60
u.mem_write(END,b'\xc3');sp=STACK+0xf008;q(sp,END);u.reg_write(UC_X86_REG_RSP,sp);u.reg_write(UC_X86_REG_RCX,MAN)
u.emu_start(reset,0,count=100);assert ri(MAN+0x30)==0
u.mem_write(MAN+0x6c,b'\1');run('clicked');assert generators[-1]=='unit'
expected_progress=1;i(MAN+0x68,1);run('clicked');assert generators[-1]=='regular'
# Fallback uses original virtual function, retaining its arguments.
i(INFO+0x5c,1)
def foreign():
 assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8))==(RANDOM,PC,METHOD)
 ret(77)
mock(0x3a4020,foreign)
assert run('dispatch',RANDOM,PC,KLASS,METHOD)==77
i(INFO+0x5c,0)
run('cleanup');assert rq(D)==rq(D+8)==rq(D+16)==0
report={'passed':True,'mode_allowance_cases':len(cases),'callback_rerolls':1002,'exhaustion_and_round_reset':True,
 'regular_and_unit_groups':True,'selection_progress_preserved':True,'button_labels_visibility_and_binding':True,
 'nonvolatile_registers_and_stack_alignment':True,'ASLR_base':hex(BASE),
 'metadata_initialization_crash_reproduced':True,'fixed_with_same_unresolved_metadata':True,
 'original_crash_reference':hex(hide_token),
 'invalid_action_reproduced_with_native_check':True,'native_check_perform_and_refresh_executed':True,
 'manager_match_owner_layout_verified':True,
 'rejected_action_does_not_redraw':True,
 'limitations':'Game/Unity boundary calls are mocked. Actual generator/rendering behavior requires in-game verification.'}
Path(m['run'],'native-validation.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
