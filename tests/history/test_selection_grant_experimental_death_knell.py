"""Exercise native selection grant branch; mock allocation/collection/Unity boundaries."""
from pathlib import Path
import sys, json, struct
OUT=Path(__file__).parent
sys.path.insert(0,str(OUT/'python-libs'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((OUT/'latest-selection-grant-experimental-death-knell.json').read_text())
pe=pefile.PE(str(Path(m['game_path'])/'GameAssembly.dll'),fast_load=True)
BASE=0x1a0000000
u=Uc(UC_ARCH_X86,UC_MODE_64)
u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for section in pe.sections:u.mem_write(BASE+section.VirtualAddress,section.get_data())
u.mem_map(0x100000,0x10000);u.mem_map(0x200000,0x10000);u.mem_map(0x300000,0x1000)
CTRL,OFF,DATA,LIST,ARRAY,PLAYER,SYSTEM=range(0x100000,0x107000,0x1000)
END=0x300000;SP=0x208000
def q(at,v):u.mem_write(at,struct.pack('<Q',v))
def i(at,v):u.mem_write(at,struct.pack('<i',v))
def rq(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
def ri(at):return struct.unpack('<i',u.mem_read(at,4))[0]
def reg(r):return u.reg_read(r)
def ret(v=0):
    u.reg_write(UC_X86_REG_RAX,v)
    sp=reg(UC_X86_REG_RSP);u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
q(CTRL+0x18,OFF);q(OFF+0x20,DATA);q(DATA+0xa8,LIST)
q(LIST+0x10,ARRAY)
u.mem_write(CTRL+0x20,b'\1')
# OfficerData.PreProcess maps serialized extraUnitLevel=1 to IsAddExtraUnit=true,
# runtime ExtraUnitLevel=0 (the game's zero-based level index).
assert m['card_after']['extraUnitLevel']==1 and m['card_after']['unitID']==[5203]
u.mem_write(DATA+0x1d0,b'\1');i(DATA+0x1d4,0)
grants=[]
def hook(uc,addr,size,user):
    rva=addr-BASE
    if rva==0x3186e0 or rva==0x3a4020:ret()
    elif rva==0xbeb8c0:
        dst=reg(UC_X86_REG_RCX);src=reg(UC_X86_REG_RDX)
        q(dst,src);i(dst+8,0);i(dst+0x10,0);ret(dst)
    elif rva==0x1291be0:
        e=reg(UC_X86_REG_RCX);lst=rq(e);index=ri(e+8)
        if index < ri(lst+0x18):
            i(e+0x10,ri(rq(lst+0x10)+0x20+4*index));i(e+8,index+1);ret(1)
        else:ret(0)
    elif rva==0x157d990:
        lst=reg(UC_X86_REG_RCX);needle=reg(UC_X86_REG_EDX)
        ret(int(needle in [ri(rq(lst+0x10)+0x20+4*j) for j in range(ri(lst+0x18))]))
    elif rva==0x1d1e610:
        assert (reg(UC_X86_REG_RCX),reg(UC_X86_REG_RDX),reg(UC_X86_REG_R8))==(SYSTEM,PLAYER,OFF)
        grants.append(1);ret()
u.hook_add(UC_HOOK_CODE,hook)
def schedule(values):
    i(LIST+0x18,len(values))
    for j,v in enumerate(values):i(ARRAY+0x20+4*j,v)
def select():
    u.reg_write(UC_X86_REG_RSP,SP);u.reg_write(UC_X86_REG_R13,CTRL);u.reg_write(UC_X86_REG_R15,SYSTEM)
    i(SP+0xc0,2);q(SP+0xa8,PLAYER)
    u.emu_start(BASE+0x1d1fa1e,BASE+0x1d1fa97,count=10000)
def round_active(n):
    u.reg_write(UC_X86_REG_RSP,SP-8);q(SP-8,END)
    u.reg_write(UC_X86_REG_RCX,DATA);u.reg_write(UC_X86_REG_EDX,n)
    u.emu_start(BASE+0x1c809a0,END,count=10000)
    return bool(reg(UC_X86_REG_RAX)&0xff)
schedule(m['card_before']['activeRound']);select()
assert not grants and round_active(1) and not round_active(2)
schedule(m['card_after']['activeRound'])
for n in range(1,101):
    count=len(grants)
    select();select()
    assert len(grants)==count+2, f'Each selection must invoke one grant, round {n}'
    assert not round_active(n), f'Unexpected scheduled grant, round {n}'
assert len(grants)==200
result=dict(native_selection_branch_tested=True, native_round_gate_tested=True,
    repeated_selection_grants=200, automatic_round_activations=0,
    boundaries_mocked='Unity unit creation and managed collection enumeration/Contains',
    in_game_tested=False)
m['validation']['native_test']=result
for p in [OUT/'latest-selection-grant-experimental-death-knell.json',Path(m['run'])/'manifest.json']:
    p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(result,indent=2))
