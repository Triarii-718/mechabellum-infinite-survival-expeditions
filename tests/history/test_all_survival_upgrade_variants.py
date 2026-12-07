"""Exercise the actual variant-retention wrapper with managed boundaries mocked."""
from pathlib import Path
import sys,json,struct,hashlib,collections
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
m=json.loads((OUT/'latest-all-survival-upgrade-variants.json').read_text(encoding='utf8'))
b=Path(sys.argv[1] if len(sys.argv)>1 else m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=b,fast_load=True)
BASE=0x1a0000000
u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(BASE,pe.OPTIONAL_HEADER.SizeOfImage)
for s in pe.sections:u.mem_write(BASE+s.VirtualAddress,s.get_data())
u.mem_map(0x100000,0x100000);u.mem_map(0x500000,0x10000);u.mem_map(0x600000,0x1000)
SELF,OFFICER_CLASS,OTHER_CLASS,TD_CLASS,METHOD,INPUT,INPUT_ARRAY,OUTPUT,OUTPUT_ARRAY,OUTPTR,GROUPS=range(0x100000,0x10b000,0x1000)
END=0x600000;SP=0x508008
def q(at,v):u.mem_write(at,struct.pack('<Q',v))
def i(at,v):u.mem_write(at,struct.pack('<i',v))
def rq(at):return struct.unpack('<Q',u.mem_read(at,8))[0]
def ri(at):return struct.unpack('<i',u.mem_read(at,4))[0]
def r(reg):return u.reg_read(reg)
def ret(v=0):
    u.reg_write(UC_X86_REG_RAX,v);sp=r(UC_X86_REG_RSP)
    u.reg_write(UC_X86_REG_RIP,rq(sp));u.reg_write(UC_X86_REG_RSP,sp+8)
q(OFFICER_CLASS+0x308,BASE+0x1c00510)
q(OTHER_CLASS+0x308,BASE+0x3b40f0)
q(TD_CLASS+0x308,BASE+0x1c581e0)
q(INPUT+0x10,INPUT_ARRAY);q(OUTPUT+0x10,OUTPUT_ARRAY)
records={};items=[]
for index,row in enumerate(m['catalog']+[
    dict(id=90018,typeID=0,kind='Officer'),dict(id=99001,typeID=0,kind='Equipment'),
    dict(id=99002,typeID=0,kind='Equipment'),dict(id=99003,typeID=99,kind='TD'),
    dict(id=99004,typeID=99,kind='TD')]):
    ptr=0x120000+index*0x300;data=ptr+0x100
    kind=row.get('kind','Officer')
    q(ptr,{'Officer':OFFICER_CLASS,'Equipment':OTHER_CLASS,'TD':TD_CLASS}[kind])
    q(ptr+0x20,data);i(data+0xb0,row['typeID'])
    records[ptr]=dict(row,kind=kind);items.append(ptr)
seed=0;add_calls=[];original_calls=[];expected_groups={};expected_original=[]
def list_items(ptr):return [rq(rq(ptr+0x10)+0x20+8*j) for j in range(ri(ptr+0x18))]
def hook(uc,addr,size,user):
    rva=addr-BASE
    if rva==0x1d2cba0:
        assert (r(UC_X86_REG_RCX),r(UC_X86_REG_RDX),r(UC_X86_REG_R8),r(UC_X86_REG_R9))==(SELF,INPUT,OUTPTR,0)
        assert r(UC_X86_REG_RSP)%16==8
        original_calls.append(1)
        # The unchanged original function supplies grouped metadata and one
        # choice per group. Non-unit groups deliberately omit siblings too.
        current=list_items(INPUT);groups=collections.defaultdict(list)
        for ptr in current:
            row=records[ptr]
            if row['kind']=='Officer' and row['typeID']>0:groups[row['typeID']].append(ptr)
        global expected_groups,expected_original
        expected_groups=dict(groups)
        chosen=[ps[seed%len(ps)] for ps in groups.values()]
        nonunit=[p for p in current if not(records[p]['kind']=='Officer' and records[p]['typeID']>0)]
        chosen+=nonunit[:2]
        expected_original=chosen[:]
        i(OUTPUT+0x18,len(chosen))
        for j,ptr in enumerate(chosen):q(OUTPUT_ARRAY+0x20+8*j,ptr)
        q(OUTPTR,GROUPS)
        encoded=json.dumps({k:[records[p]['id'] for p in v] for k,v in groups.items()},sort_keys=True).encode()
        u.mem_write(GROUPS,encoded+b'\0')
        # Original RandomTypeGroup resolves its generic List.Add MethodInfo.
        q(BASE+m['list_add_method_rva'],METHOD)
        ret(OUTPUT)
    elif rva==0x2d90:
        assert r(UC_X86_REG_RCX)==OUTPUT and r(UC_X86_REG_R8)==METHOD
        assert r(UC_X86_REG_RSP)%16==8
        ptr=r(UC_X86_REG_RDX);add_calls.append(records[ptr]['id'])
        n=ri(OUTPUT+0x18);q(OUTPUT_ARRAY+0x20+8*n,ptr);i(OUTPUT+0x18,n+1);ret()
    elif rva==0x3188f0:raise AssertionError('Unexpected native null reference')
u.hook_add(UC_HOOK_CODE,hook)
nonvolatile=[UC_X86_REG_RBX,UC_X86_REG_RBP,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]
raw_token=struct.unpack('<Q',pe.get_data(m['list_add_method_rva'],8))[0]
def run(fixture):
    q(BASE+m['list_add_method_rva'],raw_token)
    i(INPUT+0x18,len(fixture))
    for j,ptr in enumerate(fixture):q(INPUT_ARRAY+0x20+8*j,ptr)
    input_before=bytes(u.mem_read(INPUT,0x40))+bytes(u.mem_read(INPUT_ARRAY,0x20+8*len(fixture)))
    for j,reg in enumerate(nonvolatile):u.reg_write(reg,0x777700+j*0x100)
    before=[r(x) for x in nonvolatile]
    q(SP,END);u.reg_write(UC_X86_REG_RSP,SP)
    for reg,value in [(UC_X86_REG_RCX,SELF),(UC_X86_REG_RDX,INPUT),(UC_X86_REG_R8,OUTPTR),(UC_X86_REG_R9,0)]:u.reg_write(reg,value)
    u.emu_start(BASE+m['function']['rva'],END,count=200000)
    assert r(UC_X86_REG_RAX)==OUTPUT and r(UC_X86_REG_RSP)==SP+8
    assert [r(x) for x in nonvolatile]==before
    assert input_before==bytes(u.mem_read(INPUT,0x40))+bytes(u.mem_read(INPUT_ARRAY,0x20+8*len(fixture)))
    assert rq(OUTPTR)==GROUPS
    encoded=json.dumps({k:[records[p]['id'] for p in v] for k,v in expected_groups.items()},sort_keys=True).encode()
    assert bytes(u.mem_read(GROUPS,len(encoded)+1))==encoded+b'\0'
    result=list_items(OUTPUT)
    wanted=set(expected_original)|{p for p in fixture if records[p]['kind']=='Officer' and records[p]['typeID']>0}
    assert set(result)==wanted and len(result)==len(set(result))
    return result
for seed in [0,1,2,3]:
    result=run(items)
    ids={records[p]['id'] for p in result}
    assert {32101,32103}.issubset(ids) and 32102 not in ids
    assert sum(records[p]['kind']=='Officer' and records[p]['typeID']>0 for p in result)==55
    assert len(expected_groups)==27
    assert not {99003,99004}&ids
seed=0
run([]);run(items[-5:]);run(items[:1]);run(items+items[:1])
# Original selection cleanup and all other pool construction calls are intact.
old=pefile.PE(str(m['files'][0]['backup']),fast_load=True)
for rva,size in [(0x1d5ab10,0x380),(0x1d2cba0,0x880),(0x1d30be5,5),(0x1d30c0b,5)]:
    assert old.get_data(rva,size)==pe.get_data(rva,size)
report=dict(passed=True,fixtures=8,enabled_unit_upgrade_variants=55,unit_groups=27,
    both_sabertooth_variants_retained=True,disabled_mass_produced_sabertooth_not_restored=True,
    grouping_dictionary_preserved=True,non_unit_group_filtering_preserved=True,
    no_duplicate_references_added=True,empty_and_singleton_inputs=True,
    original_input_unchanged=True,native_officer_type_getter_executed=True,
    original_selection_cleanup_byte_identical=True,opening_and_other_mode_calls_unchanged=True,
    initialized_generic_method_reference_verified=True,abi_and_aslr_checked=True,
    tested_dll_sha256=hashlib.sha256(b).hexdigest(),
    limitations='Original grouping, managed List.Add, and Unity boundaries mocked. Actual generated offers require in-game verification.')
Path(m['run'],'native-validation.json').write_text(json.dumps(report,indent=2),encoding='utf8')
m['validation']['native_tests']=report
for p in [OUT/'latest-all-survival-upgrade-variants.json',Path(m['run'])/'manifest.json']:p.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(report,indent=2))
