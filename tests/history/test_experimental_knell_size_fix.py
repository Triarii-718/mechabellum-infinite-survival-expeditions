from pathlib import Path
import hashlib,json,struct,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-experimental-knell-size-fix.json').read_text());R=Path(m['run'])
dll=Path(sys.argv[sys.argv.index('--dll')+1]) if '--dll' in sys.argv else Path(m['files'][0]['staged'])
b=dll.read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase
H=0x100000;STACK=0x300000;SP=STACK+0x8008;STOP=0x400000;DATA=H+0x1000;LIST=H+0x2000;OUT=H+0x3000;CLASS=H+0x4000;STATIC=H+0x5000
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(H,0x10000);u.mem_map(STACK,0x10000);u.mem_map(STOP,0x1000)
def q(p,x):u.mem_write(p,struct.pack('<Q',x&0xffffffffffffffff))
def i(p,x):u.mem_write(p,struct.pack('<i',x))
def rq(p):return struct.unpack('<Q',u.mem_read(p,8))[0]
def reg(r):return u.reg_read(r)
def ret(value=0):
 u.reg_write(UC_X86_REG_RAX,value&0xffffffffffffffff);sp=reg(UC_X86_REG_RSP)
 u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
values=[];reads=[]
class BoundsError(Exception):pass
def hook(uc,address,count,_):
 r=address-BASE
 if address==STOP:u.emu_stop()
 elif r in [0x318510,0x305160]:ret()
 elif r==0xbd8700:
  index=reg(UC_X86_REG_EDX);reads.append(index)
  if index>=len(values):raise BoundsError(index)
  ret(values[index])
 elif r in [0x318720,0x318710]:raise AssertionError(('Native exception',hex(r)))
u.hook_add(UC_HOOK_CODE,hook)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
for z in cs.disasm(pe.get_data(0x1c863f0,224),BASE+0x1c863f0):
 if z.mnemonic=='mov' and len(z.operands)==2 and z.operands[1].type==capstone.CS_OP_MEM and z.operands[1].mem.base==capstone.x86.X86_REG_RIP:
  q(z.address+z.size+z.operands[1].mem.disp,CLASS)
q(CLASS+0xb8,STATIC);i(CLASS+0xe0,1);q(STATIC+0x50,0);q(DATA+0x98,LIST)
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
def run(level_index):
 for j,r in enumerate(NV):u.reg_write(r,0x700000+j)
 q(SP,STOP);q(OUT,12345);u.reg_write(UC_X86_REG_RSP,SP)
 for r,x in [(UC_X86_REG_RCX,DATA),(UC_X86_REG_RDX,level_index),(UC_X86_REG_R8,OUT),(UC_X86_REG_R9,0)]:u.reg_write(r,x)
 u.emu_start(BASE+0x1c863f0,STOP+1,count=10000)
 assert reg(UC_X86_REG_RIP)==STOP and reg(UC_X86_REG_RSP)==SP+8
 assert all(reg(r)==0x700000+j for j,r in enumerate(NV))
 return bool(reg(UC_X86_REG_RAX)&255),rq(OUT)
config=json.loads((Path(json.loads((P/'latest-unit-level-99.json').read_text())['run'])/'config-after.json').read_text())
rows=[r for r in config['mechDatas'] if r['sizeScale']];assert [r['id'] for r in rows]==[4001,5203]
edit=m['edits'][0];controls=[]
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['before']));u.ctl_remove_cache(BASE+0x1c863f0,BASE+0x1c864d0)
for row in rows:
 values=[x['m_rawValue'] for x in row['sizeScale']];i(LIST+0x18,len(values))
 assert run(8)==(True,values[8])
 for index in [9,45,98]:
  try:run(index)
  except BoundsError as ex:assert ex.args==(9,);controls.append(dict(unit_id=row['id'],requested_level=index+1,invalid_index=9))
  else:raise AssertionError('Original off-by-one failed to reproduce')
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['after']));u.ctl_remove_cache(BASE+0x1c863f0,BASE+0x1c864d0)
cases=0;normal_cases=0
for row in rows:
 values=[x['m_rawValue'] for x in row['sizeScale']];i(LIST+0x18,len(values))
 assert values[-1]==int(2.5*(1<<32))
 for index in range(99):
  reads.clear();assert run(index)==(True,values[min(index,8)]) and reads==[min(index,8)];cases+=1
 for index in [99,1000]:assert run(index)==(True,values[8]);cases+=1
for row in config['mechDatas']:
 if row['sizeScale']:continue
 values=[];i(LIST+0x18,0)
 for index in [0,8,9,45,98]:
  reads.clear();assert run(index)==(False,0) and not reads;normal_cases+=1
values=[1<<32];i(LIST+0x18,1)
for index in range(99):assert run(index)==(True,1<<32);cases+=1
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),ASLR_base=hex(BASE),
 original_size_table_exceptions_reproduced=controls,native_custom_scale_cases=cases,native_no_scale_cases=normal_cases,
 original_levels_1_to_9_exact=True,levels_10_to_99_hold_original_final_scale=2.5,
 native_all_lookup_indices_within_bounds=True,shared_interface_method_used_by_mech_creation=True,
 nonvolatile_registers_and_stack_preserved=True,
 limitations='Actual native shared size lookup runs in a CPU emulator with managed list and metadata boundaries mocked. Full mech creation/promotion/rendering in game has not been performed.')
name='native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json'
output=Path(sys.argv[sys.argv.index('--output')+1]) if '--output' in sys.argv else R/name
output.write_text(json.dumps(report,indent=2),encoding='utf8');print(json.dumps(report,indent=2))
