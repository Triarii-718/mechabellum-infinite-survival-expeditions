from pathlib import Path
import json,sys,struct,hashlib
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'));import pefile,capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((P/'latest-complete-survival-bundle.json').read_text());R=Path(m['run']);b=Path(m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b);BASE=0x1a0000000 if '--aslr' in sys.argv else pe.OPTIONAL_HEADER.ImageBase
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
H=0x1000000;STACK=0x2000000;STOP=0x3000000;SP=STACK+0xf008;u.mem_map(H,0x400000);u.mem_map(STACK,0x10000);u.mem_map(STOP,0x1000)
DATA=H;LISTS=[H+0x1000+j*0x1000 for j in range(4)];METHOD=H+0x6000;CTX=H+0x6100;GEN=H+0x6200;ADDINFO=H+0x6300;ITEMINFO=H+0x6400
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
q=lambda p,x:u.mem_write(p,struct.pack('<Q',x));i=lambda p,x:u.mem_write(p,struct.pack('<i',x));rq=lambda p:struct.unpack('<Q',u.mem_read(p,8))[0];ri=lambda p:struct.unpack('<i',u.mem_read(p,4))[0];reg=lambda x:u.reg_read(x)
def rip(r):
 z=next(cs.disasm(pe.get_data(r,15),BASE+r));return z.address+z.size+next(o.mem.disp for o in z.operands if o.type==capstone.CS_OP_MEM)
u.mem_write(rip(0x1c86756),b'\x01');u.mem_write(rip(0x1c865aa),b'\x01')
q(BASE+m['xp_extension']['list_add_method_slot_rva'],METHOD);q(METHOD+0x20,CTX);q(CTX+0xc0,GEN);q(GEN+0x70,ADDINFO);q(ADDINFO+0x20,CTX);q(GEN+0x78,H+0x6500);q(H+0x6520,H+0x6600);q(H+0x66c0,H+0x6700);q(H+0x67f0,H+0x6800);q(rip(0x1c86605),ITEMINFO)
NV=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15];state={};queries=0;resizecalls=0
v=json.loads((P/'latest-version-port.json').read_text());old=json.loads((P/'latest-unit-level-99.json').read_text());cfg=json.loads((Path(old['run'])/'config-after.json').read_text());rows=cfg['mechExpDatas'];expected=json.loads(Path(m['xp_extension']['table_file']).read_text());expected={x['id']:x['levels'] for x in expected}
def ret(x=0):
 u.reg_write(UC_X86_REG_RAX,x&0xffffffffffffffff);sp=reg(UC_X86_REG_RSP);u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
def values(p):return [ri(rq(p+0x10)+0x20+j*4) for j in range(ri(p+0x18))]
def hook(uc,at,size,user):
 global queries,resizecalls
 if at==STOP:uc.emu_stop();return
 if at==BASE+0x157eee0:
  assert reg(UC_X86_REG_RSP)%16==8
  assert reg(UC_X86_REG_R8)==ADDINFO
  resizecalls+=1
 if at==BASE+0x4820:
  assert reg(UC_X86_REG_RSP)%16==8
  li=reg(UC_X86_REG_RCX);newcap=reg(UC_X86_REG_EDX)
  vals=values(li);assert newcap>=len(vals)
  assert reg(UC_X86_REG_R8)==H+0x6800
  new=state['alloc'];state['alloc']+=0x1000;q(new+0x18,newcap)
  for j,x in enumerate(vals):i(new+0x20+j*4,x)
  q(li+0x10,new);ret();return
 if at==BASE+0xc03eb0:
  li=reg(UC_X86_REG_RCX);j=reg(UC_X86_REG_EDX);assert j<ri(li+0x18);queries+=1;ret(ri(rq(li+0x10)+0x20+j*4));return
 if at in [BASE+0x318720,BASE+0x318710]:raise AssertionError(('native exception',hex(at)))
u.hook_add(UC_HOOK_CODE,hook)
def run(rva,rcx=DATA,rdx=0,r8=0,rbx=None):
 q(SP,STOP);u.reg_write(UC_X86_REG_RSP,SP)
 for j,rr in enumerate(NV):u.reg_write(rr,0xabba000+j)
 if rbx is not None:u.reg_write(UC_X86_REG_RBX,rbx)
 before=[reg(rr) for rr in NV]
 for rr,x in [(UC_X86_REG_RCX,rcx),(UC_X86_REG_RDX,rdx),(UC_X86_REG_R8,r8),(UC_X86_REG_R9,0)]:u.reg_write(rr,x)
 try:u.emu_start(BASE+rva,STOP+1,count=1000000)
 except Exception as ex:
  ip=reg(UC_X86_REG_RIP);print('Failed',hex(ip),'rva',hex(ip-BASE),'args',[hex(reg(x)) for x in [UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_RAX]])
  print([(hex(z.address-BASE),z.mnemonic,z.op_str) for z in cs.disasm(bytes(u.mem_read(ip,24)),ip)])
  raise
 assert reg(UC_X86_REG_RIP)==STOP and reg(UC_X86_REG_RSP)==SP+8
 assert [reg(rr) for rr in NV]==before
 return reg(UC_X86_REG_RAX)
# Populate actual serialized field offsets from the game's own PreProcess instructions.
fields=[]
for z in cs.disasm(pe.get_data(0x1c86750,3552),BASE+0x1c86750):
 if z.mnemonic=='mov' and z.op_str.startswith('edx, dword ptr [rbx + '):fields.append(z.operands[1].mem.disp)
assert fields[:9]==list(range(0x28,0x4c,4))
allcases=0
for row in rows:
 u.mem_write(DATA,bytes(0x200));i(DATA+0x10,row['id']);state['alloc']=H+0x20000
 for j,li in enumerate(LISTS):
  u.mem_write(li,bytes(0x100));arr=H+0x10000+j*0x1000;q(li+0x10,arr);q(arr+0x18,0);q(DATA+0xb0+j*8,li)
 # Fields xp1..9, promotion XP2..9, supply2..9 and score1..9.
 vals=[row['lootExpLv'+str(j)] for j in range(1,10)]+[row['upgradeLv'+str(j)] for j in range(2,10)]+[row['upgradeSupplyLv'+str(j)] for j in range(2,10)]+[row['scoreLv'+str(j)] for j in range(1,10)]
 assert len(vals)==34
 for j,x in enumerate(vals):i(DATA+0x28+j*4,x)
 run(0x1c86750)
 assert values(LISTS[0])==expected[row['id']] and ri(LISTS[0]+0x1c)==99
 assert values(LISTS[1])==[0]+[row['upgradeLv'+str(j)] for j in range(2,10)]
 assert values(LISTS[2])==[0]+[row['upgradeSupplyLv'+str(j)] for j in range(2,10)]
 assert values(LISTS[3])==[row['scoreLv'+str(j)] for j in range(1,10)]
 for level in range(1,100):assert run(0x1c86730,rdx=level-1)==expected[row['id']][level-1];allcases+=1
 assert run(0x1c86730,rdx=99)==expected[row['id']][-1]
 # The shared generic getter keeps its original clamping on every other array.
 for j in [1,2,3]:assert run(0x1c865a0,rdx=LISTS[j],r8=98)==values(LISTS[j])[-1]
 # Re-entering only the extension does not append a second set of entries.
 before=values(LISTS[0]);run(m['xp_extension']['function']['rva'],rbx=DATA);assert values(LISTS[0])==before
 # Capacity 128 exercises a fully preallocated table, so all 90 new values use the fast path.
 li=LISTS[0];arr=rq(li+0x10);i(li+0x18,9);i(li+0x1c,9);calls=resizecalls;run(m['xp_extension']['function']['rva'],rbx=DATA);assert values(li)==before and resizecalls==calls
report=dict(passed=True,tested_dll_sha256=hashlib.sha256(b).hexdigest(),base=hex(BASE),unit_rows=len(rows),all_levels_checked=allcases,native_preprocess_list_growth_and_original_lookup_executed=True,table_lengths=99,first_nine_exact=True,promotion_xp_supply_and_score_arrays_unchanged=True,allocation_resize_and_preallocated_fast_paths_verified=True,repeated_extension_does_not_duplicate=True,level_100_lookup_clamps_to_99=True,stack_and_nonvolatile_registers_preserved=True,limitations='Actual native table initialization, extension and original XP lookup execute. Managed array allocation/copy during capacity changes and List<int> item access are mocked; actual AddWithResize executes; gameplay and Unity rendering are not tested.')
(R/('kill-xp-aslr.json' if '--aslr' in sys.argv else 'kill-xp-original-base.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
