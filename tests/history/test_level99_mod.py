"""Run actual patched native level/XP/icon paths with managed/Unity boundaries mocked."""
from pathlib import Path
import sys,json,struct,hashlib
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-unit-level-99.json').read_text());R=Path(m['run']);dll=Path(sys.argv[sys.argv.index('--dll')+1]) if '--dll' in sys.argv else Path(m['files'][0]['staged']);b=dll.read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase;HEAP=0x100000;STACK=0x300000;STOP=0x400000;SP=STACK+0x8008
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(HEAP,0x100000);u.mem_map(STACK,0x10000);u.mem_map(STOP,0x1000)
q=lambda p,v:u.mem_write(p,struct.pack('<Q',v));i=lambda p,v:u.mem_write(p,struct.pack('<i',v))
rq=lambda p:struct.unpack('<Q',u.mem_read(p,8))[0];ri=lambda p:struct.unpack('<i',u.mem_read(p,4))[0]
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
CLASS=HEAP+0x100;CARD=HEAP+0x1000;TEAM=HEAP+0x2000;DATASET=HEAP+0x3000;DATA=HEAP+0x4000;LIST=HEAP+0x5000;METHOD=HEAP+0x6000;CONTEXT=HEAP+0x7000;OWNER=HEAP+0x8000
q(CLASS+0xb8,HEAP+0x9000);i(CLASS+0xe0,1);q(CARD+0x30,DATASET);q(CARD+0x48,TEAM);q(DATA+0xb8,LIST);q(METHOD+0x38,CONTEXT);q(CONTEXT+0x18,CLASS)
values=[];level_index=0;max_limit=0;states=[];errors=[]
def ret(value=0):
 u.reg_write(UC_X86_REG_RAX,value&0xffffffffffffffff);s=u.reg_read(UC_X86_REG_RSP);r=rq(s);u.reg_write(UC_X86_REG_RSP,s+8);u.reg_write(UC_X86_REG_RIP,r)
def hook(uc,address,count,_):
 if address==STOP:u.emu_stop()
 elif address in [BASE+0x318510,BASE+0x305160]:ret()
 elif address in [BASE+0xc03eb0,BASE+0xbd8700]:ret(values[u.reg_read(UC_X86_REG_EDX)])
 elif address==BASE+0x4150:ret(level_index)
 elif address==BASE+0x1d97700:
  assert u.reg_read(UC_X86_REG_EDX)==4;ret(max_limit)
 elif address in [BASE+0x21eff80,BASE+0x2203910]:ret(LIST)
 elif address==BASE+0x2da4bb0:ret(1)
 elif address==BASE+0x2d88700:ret(u.reg_read(UC_X86_REG_RCX))
 elif address==BASE+0x2d8b750:
  index=(u.reg_read(UC_X86_REG_RCX)-HEAP-0x10000)//0x100;states[index]=bool(u.reg_read(UC_X86_REG_EDX)&255);ret()
 elif address==BASE+0x2d4ba50:errors.append('validation error');ret()
 elif address in [BASE+0x318720,BASE+0x318710]:raise AssertionError(('Native exception',hex(address),hex(u.reg_read(UC_X86_REG_RIP))))
u.hook_add(UC_HOOK_CODE,hook)
def run(rva,rcx=0,rdx=0,r8=0,r9=0):
 for j,reg in enumerate(NV):u.reg_write(reg,0x700000+j)
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for reg,value in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,r9)]:u.reg_write(reg,value&0xffffffffffffffff)
 u.emu_start(BASE+rva,STOP+1,count=100000)
 assert u.reg_read(UC_X86_REG_RIP)==STOP,('Did not return',hex(rva),hex(u.reg_read(UC_X86_REG_RIP)))
 assert u.reg_read(UC_X86_REG_RSP)==SP+8
 assert all(u.reg_read(reg)==0x700000+j for j,reg in enumerate(NV)),('Nonvolatile register',hex(rva))
 return u.reg_read(UC_X86_REG_RAX)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for rva,size in [(0x1c6ce30,160),(0x1c1c3a0,112),(0x1a3f660,480),(0x1c86680,32)]:
 for ins in cs.disasm(pe.get_data(rva,size),BASE+rva):
  if ins.mnemonic=='mov' and ', qword ptr [rip + 0x' in ins.op_str:
   disp=int(ins.op_str.split('[rip + ')[1].split(']')[0],16);q(ins.address+ins.size+disp,CLASS)
xp=json.loads((R/'xp-progression.json').read_text());xp_cases=0
for row in xp['unit_progressions']:
 i(DATA+0x10,row['id']);values=[0]+[row['costs'][str(k)] for k in range(2,10)];i(LIST+0x18,len(values))
 for level in range(2,100):
  answer=run(0x1c86680,DATA,level-1);assert answer==row['costs'][str(level)],(row['id'],level,answer,row['costs'][str(level)]);xp_cases+=1
 assert run(0x1c86680,DATA,1000)==row['costs']['99']
i(DATA+0x10,123456);values=[0,11,22,33,44,55,66,77,88];i(LIST+0x18,9)
assert run(0x1c86680,DATA,98)==88,'Unknown IDs must retain original fallback'
cap_cases=0
for value in [-20,-1,0,8,9,49,98,99,1000]:assert run(0x1c6b210,value)==max(0,min(value,98));cap_cases+=1
assert run(0x1c6ce30)==99
for max_limit in [0,1,3,9,99,200]:
 expected=98 if max_limit<=0 else min(98,max_limit-1)
 assert run(0x1c06440,CARD)==expected;cap_cases+=1
 for current in [0,7,8,9,49,97,98]:
  i(TEAM+0x2c,current);assert run(0x1c06850,CARD)==min(current+1,expected);cap_cases+=1
  i(TEAM+0x30,expected if current==expected else 12345);run(0x1c07080,CARD);assert ri(TEAM+0x30)==expected;cap_cases+=1
for level in [1,9,10,99,0,100]:
 i(DATA+0x28,level);errors.clear();run(0x1c1c3a0,DATA);assert bool(errors)==(level not in range(1,100));cap_cases+=1
arrays=json.loads((R/'array-changes.json').read_text());trees={168:json.loads((R/'config-after.json').read_text()),**{int(k):v for k,v in json.loads((R/'extended-data.json').read_text()).items()}};bonus_cases=0
for ch in arrays:
 row=next(x for x in trees[ch['object_id']][ch['table']] if x['id']==ch['id']);arr=row[ch['field']];fixed=isinstance(arr[0],dict);values=[x['m_rawValue'] if fixed else x for x in arr];i(LIST+0x18,len(arr))
 for level in range(1,100):
  level_index=level-1;answer=run(0xb007d0 if fixed else 0xb00a60,DATA,LIST,OWNER,METHOD);assert answer==values[level-1];bonus_cases+=1
values=[77];i(LIST+0x18,1);level_index=98;assert run(0xb00a60,DATA,LIST,OWNER,METHOD)==77
# Actual patched rank selector; Unity's visual calls are mocked.
PANEL=HEAP+0x20000;q(PANEL+0x60,LIST);i(LIST+0x18,9)
# Replace the values with component pointers for the icon selector.
values=[HEAP+0x10000+j*0x100 for j in range(9)];icon_cases=[]
for level in range(1,100):
 states=[False]*9;run(0x1a3f660,PANEL,level-1);assert [i+1 for i,x in enumerate(states) if x]==[min(level,9)]
 icon_cases.append(dict(level=level,active_badge=min(level,9)))
# Raw stored-level accessors, which the snapshot data uses, preserve index 98.
run(0x4702e0,DATA,98);assert run(0x3d5510,DATA)==98
attrs=trees[168]['attributeUpgradeDatas'];assert len(attrs)==99
assert all(x['level']==level and x['lifeRating']['m_rawValue']==x['damageRating']['m_rawValue']==level*(1<<32) for level,x in enumerate(attrs,1))
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),ASLR_base=hex(BASE),xp_requirement_cases=xp_cases,xp_all_101_units_all_target_levels_2_to_99=True,
 unknown_xp_id_fallback_preserved=True,cap_and_validator_cases=cap_cases,explicit_lower_caps_preserved=True,
 native_bonus_getter_cases=bonus_cases,constant_bonuses_unchanged=True,native_icon_cases=icon_cases,
 stored_level_index_98_preserved=True,stat_levels_checked=99,nonvolatile_registers_and_stack_preserved=True,
 limitations='Native code executes in a CPU emulator with managed/Unity calls mocked. Actual gameplay and complete in-game save/reload have not been performed.')
output=Path(sys.argv[sys.argv.index('--output')+1]) if '--output' in sys.argv else R/('native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json')
output.write_text(json.dumps(report,indent=2),encoding='utf8')
print(json.dumps({k:v for k,v in report.items() if k not in ['native_icon_cases']},indent=2))
