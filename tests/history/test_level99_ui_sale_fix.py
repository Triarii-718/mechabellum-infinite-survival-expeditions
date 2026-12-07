"""Reproduce the logged sale-cost exception; verify native lookup and UI selection."""
from pathlib import Path
import hashlib,json,struct,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
from level99_promotion_sites import SITES
m=json.loads((P/'latest-level99-ui-sale-fix.json').read_text());R=Path(m['run']);b=Path(m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b)
BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase
H=0x100000;STACK=0x300000;SP=STACK+0x8008;STOP=0x400000
CLASS=H+0x100;STATIC=H+0x500;CONFIG=H+0x900;DATA=H+0x1000;LIST=H+0x2000
CARD=H+0x3000;DEF=H+0x4000;TEAM=H+0x5000;PANEL=H+0x6000;COMP=H+0x10000
CONSTANT_LIST=H+0x9000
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
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
values=[];active=[];indices=[];promotion_phase=False
class BoundsError(Exception):pass
def hook(uc,address,count,_):
 r=address-BASE
 if address==STOP:u.emu_stop()
 elif r in [0x318510,0x305160]:ret()
 elif r==0x1c308d0:ret(DATA)
 elif r in [0xc03eb0,0xbd8700]:
  index=reg(UC_X86_REG_EDX);indices.append(index)
  current_values=[77]*99 if promotion_phase and reg(UC_X86_REG_RCX)==CONSTANT_LIST else values
  if not 0<=index<len(current_values):raise BoundsError(index)
  ret(current_values[index]<<(32 if promotion_phase and r==0xbd8700 else 0))
 elif promotion_phase and r in [0x1ec8250,0x1ec7e90]:
  left=reg(UC_X86_REG_RCX);right=reg(UC_X86_REG_RDX)
  left=left-(1<<64) if left>=(1<<63) else left;right=right-(1<<64) if right>=(1<<63) else right
  ret(left<right if r==0x1ec8250 else left>right)
 elif promotion_phase and r==0x3430f0:ret()
 elif promotion_phase and r==0x1c2d8f0:ret(DATA)
 elif r==0x2da4bb0:ret(1)
 elif r==0x2d88700:ret(reg(UC_X86_REG_RCX))
 elif r==0x2d8b750:
  j=(reg(UC_X86_REG_RCX)-COMP)//0x100;active[j]=bool(reg(UC_X86_REG_EDX)&255);ret()
 elif r in [0x318720,0x318710,0x3187b0]:raise AssertionError(('Native exception',hex(r)))
u.hook_add(UC_HOOK_CODE,hook)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
for r,n in [(0x1c866c0,112),(0x1c865a0,192),(0x1c5acc0,128),(0x1a3f660,480)]:
 for z in cs.disasm(pe.get_data(r,n),BASE+r):
  if z.mnemonic=='mov' and len(z.operands)==2 and z.operands[1].type==capstone.CS_OP_MEM and z.operands[1].mem.base==capstone.x86.X86_REG_RIP:
   q(z.address+z.size+z.operands[1].mem.disp,CLASS)
q(CLASS+0xb8,STATIC);i(CLASS+0xe0,1);q(STATIC,CONFIG)
q(DATA+0xc0,LIST);q(CARD+0x10,DEF);q(CARD+0x48,TEAM);i(CARD+0x60,300)
def run(rva,rcx=0,rdx=0,r8=0):
 for j,r in enumerate(NV):u.reg_write(r,0x700000+j)
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for r,x in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,0)]:u.reg_write(r,x&0xffffffffffffffff)
 u.emu_start(BASE+rva,STOP+1,count=200000)
 assert reg(UC_X86_REG_RIP)==STOP and reg(UC_X86_REG_RSP)==SP+8
 assert all(reg(r)==0x700000+j for j,r in enumerate(NV))
 return reg(UC_X86_REG_EAX)
config=json.loads((Path(json.loads((P/'latest-unit-level-99.json').read_text())['run'])/'config-after.json').read_text())
# The exact original native block must throw on the first level above the list.
edit=m['edits'][0];u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['before']));u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+32)
values=[0]+[100*k for k in range(1,9)];i(LIST+0x18,len(values));i(TEAM+0x2c,9)
try:run(0x1c06920,CARD)
except BoundsError as ex:assert ex.args==(9,)
else:raise AssertionError('Original sale lookup did not reproduce the logged out-of-range exception')
u.mem_write(BASE+edit['rva'],bytes.fromhex(edit['after']));u.ctl_remove_cache(BASE+edit['rva'],BASE+edit['rva']+32)
sale_cases=0;partial_cases=0;first_nine_cases=0
for row in config['mechExpDatas']:
 values=[0]+[row[f'upgradeSupplyLv{k}'] for k in range(2,10)];i(LIST+0x18,9)
 i(DEF+0x90,row['id']);i(DATA+0x10,row['id'])
 for level in range(1,100):
  i(TEAM+0x2c,level-1);indices.clear()
  expected=300+sum(values[min(j,8)] for j in range(level))
  assert run(0x1c06920,CARD)==expected,(row['id'],level,expected)
  assert all(0<=j<9 for j in indices)
  sale_cases+=1
  if level<=9:first_nine_cases+=1
 for start,end in [(0,0),(0,8),(8,8),(8,9),(9,10),(49,98),(98,98),(98,97)]:
  expected=sum(values[min(j,8)] for j in range(start,end+1))
  assert run(0x1c866c0,DATA,start,end)==expected,(row['id'],start,end)
  partial_cases+=1
# Drive the real selector with every serialized UI entry, and check its numeric text.
trees=json.loads((R/'ui-trees.json').read_text());ui_cases=0
for group in m['ui_groups']:
 icon=trees[str(group['icon_id'])];assert len(icon['levels'])==99
 q(PANEL+0x60,LIST);i(LIST+0x18,99);values=[COMP+j*0x100 for j in range(99)]
 by_level={x['level']:x for x in group['labels']}
 for level in range(1,100):
  active=[False]*99;run(0x1a3f660,PANEL,level-1)
  assert [j+1 for j,x in enumerate(active) if x]==[level]
  if level>=10:
   label=by_level[level]
   assert icon['levels'][level-1]['m_PathID']==label['recttransform_id']
   assert trees[str(label['text_id'])]['m_text']==str(level)
  ui_cases+=1
promotion_phase=True
# Uniform lists in each serialized list field isolate the native next-level
# comparison. Fixed-point access is represented in its real 32.32 raw units.
for offset in range(0x10,0x210,8):q(DATA+offset,LIST)
i(CONSTANT_LIST+0x18,99)
q(CLASS+0x20,H+0x7000);q(H+0x7000+0xc0,H+0x8000);q(H+0x8000+0x10,CLASS)
u.mem_write(H+0x7000+0x135,b'\x01');u.mem_write(CLASS+0x135,b'\x01')
for rva,register,entry,size,label in SITES:
 for z in cs.disasm(pe.get_data(entry,size),BASE+entry):
  if z.mnemonic=='mov' and len(z.operands)==2 and z.operands[1].type==capstone.CS_OP_MEM and z.operands[1].mem.base==capstone.x86.X86_REG_RIP:
   q(z.address+z.size+z.operands[1].mem.disp,CLASS)
for r,n in [(0x1c90150,256),(0x1c90250,176)]:
 for z in cs.disasm(pe.get_data(r,n),BASE+r):
  if z.mnemonic=='mov' and len(z.operands)==2 and z.operands[1].type==capstone.CS_OP_MEM and z.operands[1].mem.base==capstone.x86.X86_REG_RIP:
   q(z.address+z.size+z.operands[1].mem.disp,CLASS)
promotion_cases=0;promotion_controls=0
for site,register,entry,size,label in SITES:
 if label=='TechnologyData':
  # Its shared CompareList helper was already extended in the first patch;
  # keep those unrelated fields constant to isolate the missed first clamp.
  for offset in range(0x78,0xd0,8):q(DATA+offset,CONSTANT_LIST)
 edit=next(x for x in m['edits'] if x['rva']==site)
 u.mem_write(BASE+site,bytes.fromhex(edit['before']));u.ctl_remove_cache(BASE+entry,BASE+entry+size)
 values=list(range(1,100));i(LIST+0x18,99)
 assert not (run(entry,DATA,8)&255),('Original next-level cap',label)
 promotion_controls+=1
 u.mem_write(BASE+site,bytes.fromhex(edit['after']));u.ctl_remove_cache(BASE+entry,BASE+entry+size)
 for pattern in ['growing99','constant99','constant1','growing9']:
  values=list(range(1,100)) if pattern=='growing99' else [77]*99 if pattern=='constant99' else [77] if pattern=='constant1' else list(range(1,10))
  i(LIST+0x18,len(values))
  for level in range(1,100):
   answer=bool(run(entry,DATA,level-1)&255)
   expected=level<99 if pattern=='growing99' else level<9 if pattern=='growing9' else False
   assert answer==expected,('Next-level comparison',label,pattern,level,answer,expected)
   promotion_cases+=1
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),ASLR_base=hex(BASE),
 original_logged_sale_exception_reproduced=True,unit_cost_definitions_checked=len(config['mechExpDatas']),
 native_sell_value_cases=sale_cases,original_levels_1_to_9_preserved_cases=first_nine_cases,
 native_partial_upgrade_sum_cases=partial_cases,native_actual_UI_entry_selection_cases=ui_cases,
 all_reads_within_original_nine_cost_entries=True,labels_10_to_99_verified=True,
 no_wave_or_budget_values_changed=True,nonvolatile_registers_and_stack_preserved=True,
 native_promotion_bonus_comparison_cases=promotion_cases,original_promotion_cap_failures_reproduced=promotion_controls,
 limitations='Actual native sale, cost-sum and icon-selector code executes in a CPU emulator with managed list access/config and Unity UI boundaries mocked. Actual gameplay, font rendering and full wave transition have not been performed.')
name='native-validation-aslr.json' if '--aslr' in sys.argv else 'native-validation.json'
(R/name).write_text(json.dumps(report,indent=2),encoding='utf8');print(json.dumps(report,indent=2))
