"""Build and emulate the selected-tech strip bounds checks; installation is separate."""
from pathlib import Path
import sys,struct,hashlib,json
OUT=Path(__file__).parent;sys.path.insert(0,str(OUT/'python-libs'))
import pefile,capstone
ROOT=Path(r'C:\Program Files (x86)\Steam\steamapps\common\Mechabellum')
original=(ROOT/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes()
assert hashlib.sha256(original).hexdigest()=='004f6bbbaa0c39d8c4a7026f27f4790a0128a13d446305e072fdf42c3714f7e0'
pe=pefile.PE(data=original,fast_load=True)
assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size==0
align=lambda value,a:(value+a-1)//a*a
new_rva=align(max(s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections),pe.OPTIONAL_HEADER.SectionAlignment)
new_raw=align(len(original),pe.OPTIONAL_HEADER.FileAlignment)
header_at=pe.sections[-1].get_file_offset()+40
assert header_at+40<=min(s.PointerToRawData for s in pe.sections if s.PointerToRawData)
def jump(at,to):return b'\xe9'+struct.pack('<i',to-(at+5))
def guard(rva,continuation,stolen,compare):
    code=bytearray.fromhex('488b4178 4885c0 7400')
    code+=compare+b'\x73\0'+stolen
    code+=jump(rva+len(code),continuation)
    ret=len(code);code+=b'\xc3'
    code[8]=ret-9
    cmp_branch_disp=9+len(compare)+1
    code[cmp_branch_disp]=ret-(cmp_branch_disp+1)
    return bytes(code)
show_rva=0x1b0e200;hide_rva=0x1b0d3a0
show_at=pe.get_offset_from_rva(show_rva);hide_at=pe.get_offset_from_rva(hide_rva)
show_stolen=original[show_at:show_at+5];hide_stolen=original[hide_at:hide_at+5]
assert show_stolen.hex()=='4053555657' and hide_stolen.hex()=='48895c2408'
show_stub=guard(new_rva,show_rva+5,show_stolen,bytes.fromhex('443b4018'))
hide_stub=guard(new_rva+0x40,hide_rva+5,hide_stolen,bytes.fromhex('3b5018'))
payload=bytearray(b'\xcc'*0x80);payload[:len(show_stub)]=show_stub;payload[0x40:0x40+len(hide_stub)]=hide_stub
section=struct.pack('<8sIIIIIIHHI',b'.mbfix\0\0',len(payload),new_rva,pe.OPTIONAL_HEADER.FileAlignment,new_raw,0,0,0,0,0x60000020)
edits=[]
def edit(at,data,label):edits.append(dict(offset=at,before=original[at:at+len(data)].hex(),after=data.hex(),label=label))
edit(0x184cbb0,bytes.fromhex('b801000000c3'),'Generic local unlock check')
edit(show_at,jump(show_rva,new_rva),'Bounds guard for selected-icon display')
edit(hide_at,jump(hide_rva,new_rva+0x40),'Bounds guard for selected-icon removal')
empty_at=pe.get_offset_from_rva(0x1b0d341)
assert original[empty_at:empty_at+4].hex()=='0f4d7818'
edit(empty_at,b'\x90'*4,'Search every logical selection slot for reselection')
edit(pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),struct.pack('<H',len(pe.sections)+1),'PE section count')
edit(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),struct.pack('<I',align(new_rva+len(payload),pe.OPTIONAL_HEADER.SectionAlignment)),'PE image size')
edit(header_at,section,'Executable bounds-guard section')
modified=bytearray(original)
for e in edits:modified[e['offset']:e['offset']+len(bytes.fromhex(e['after']))]=bytes.fromhex(e['after'])
modified+=b'\0'*(new_raw-len(modified))+payload+b'\0'*(pe.OPTIONAL_HEADER.FileAlignment-len(payload))
check=pefile.PE(data=bytes(modified),fast_load=True)
assert len(check.sections)==len(pe.sections)+1 and check.sections[-1].Name.rstrip(b'\0')==b'.mbfix'
assert check.get_data(new_rva,len(payload))==payload
OUT.joinpath('ui-fix-staged').mkdir(exist_ok=True)
OUT.joinpath('ui-fix-staged/GameAssembly.dll').write_bytes(modified)
manifest=dict(original_hash=hashlib.sha256(original).hexdigest(),v1_hash='d36362307676c22a86561cd9bfb828801eedb72928c26f6a4cbbe5cc7d33273b',
    patched_hash=hashlib.sha256(modified).hexdigest(),original_size=len(original),patched_size=len(modified),new_rva=new_rva,new_raw=new_raw,payload=bytes(modified[len(original):]).hex(),edits=edits)
OUT.joinpath('ui-fix-build.json').write_text(json.dumps(manifest,indent=2),encoding='utf8')
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for name,code,rva in [('Show',show_stub,new_rva),('Hide',hide_stub,new_rva+0x40)]:
    print(name,[(hex(i.address),i.mnemonic,i.op_str) for i in cs.disasm(code,rva)])
print('patched SHA256',manifest['patched_hash'])

from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
cases=0
for name,code,rva,continuation,index_reg,stack_delta in [('Show',show_stub,new_rva,show_rva+5,UC_X86_REG_R8,32),('Hide',hide_stub,new_rva+0x40,hide_rva+5,UC_X86_REG_RDX,0)]:
    for count in [0,6,20]:
      for index in [-1,0,5,6,7,9,19,20,1000]:
       for null_list in [False,True]:
        emu=Uc(UC_ARCH_X86,UC_MODE_64)
        base=0x180000000;emu.mem_map(base+new_rva,0x1000);emu.mem_write(base+rva,code)
        emu.mem_map(base+(continuation&~0xfff),0x1000)
        emu.mem_map(0x100000,0x4000);emu.mem_map(0x200000,0x4000)
        obj=0x100000;lst=0x101000;stack=0x203000;sentinel=0x102000
        emu.mem_write(obj+0x78,struct.pack('<Q',0 if null_list else lst));emu.mem_write(lst+0x18,struct.pack('<I',count))
        emu.mem_write(stack,struct.pack('<Q',sentinel));emu.reg_write(UC_X86_REG_RSP,stack)
        emu.reg_write(UC_X86_REG_RCX,obj);emu.reg_write(UC_X86_REG_RDX,0x1234);emu.reg_write(UC_X86_REG_R8,0x5678)
        emu.reg_write(index_reg,index&0xffffffff)
        for reg,value in [(UC_X86_REG_RBX,0x11),(UC_X86_REG_RBP,0x22),(UC_X86_REG_RSI,0x33),(UC_X86_REG_RDI,0x44)]:emu.reg_write(reg,value)
        stop=[]
        def hook(uc,address,size,data):
            if address in [base+continuation,sentinel]:stop.append(address);uc.emu_stop()
        emu.hook_add(UC_HOOK_CODE,hook)
        emu.emu_start(base+rva,0,count=30)
        valid=not null_list and 0<=index<count
        assert stop==[base+continuation if valid else sentinel],(name,count,index,null_list,stop)
        assert emu.reg_read(UC_X86_REG_RSP)==(stack-stack_delta if valid else stack+8)
        assert emu.reg_read(UC_X86_REG_RCX)==obj
        assert emu.reg_read(index_reg)&0xffffffff==index&0xffffffff
        cases+=1
print('PASS',cases,'machine-code guard cases including null lists, negative indexes, and slots beyond six')

# Execute the actual GetEmptySlot loop, supplying its List<int> indexer and
# metadata-initializer helpers. Reproduce the old six-slot failure as a control.
from unicorn import UC_HOOK_MEM_UNMAPPED,UC_MEM_READ_UNMAPPED,UC_MEM_WRITE_UNMAPPED
def run_empty_slot(image,values):
    uc=Uc(UC_ARCH_X86,UC_MODE_64);base=0x180000000
    start=0x1b0d2d0;code_at=pe.get_offset_from_rva(start)
    uc.mem_map(base+(start&~0xfff),0x1000);uc.mem_write(base+start,bytes(image[code_at:code_at+0xd0]))
    uc.mem_map(0x100000,0x6000);uc.mem_map(0x200000,0x4000)
    selected=0x100000;panel=0x101000;icons=0x102000;sentinel=0x103000;stack=0x203000
    uc.mem_write(panel+0x78,struct.pack('<Q',icons));uc.mem_write(icons+0x18,struct.pack('<I',6))
    uc.mem_write(selected+0x18,struct.pack('<I',len(values)));uc.mem_write(stack,struct.pack('<Q',sentinel))
    uc.reg_write(UC_X86_REG_RCX,panel);uc.reg_write(UC_X86_REG_RDX,selected);uc.reg_write(UC_X86_REG_RSP,stack)
    initializer=base+0x3186e0;indexer=base+0xbf64c0
    for addr in [initializer,indexer]:uc.mem_map(addr&~0xfff,0x1000);uc.mem_write(addr,b'\xc3')
    def memory(uc,access,address,size,value,data):
        if access not in [UC_MEM_READ_UNMAPPED,UC_MEM_WRITE_UNMAPPED]:return False
        uc.mem_map(address&~0xfff,0x1000);return True
    def hook(uc,address,size,data):
        if address==indexer:uc.reg_write(UC_X86_REG_EAX,values[uc.reg_read(UC_X86_REG_EDX)])
        if address==sentinel:uc.emu_stop()
    uc.hook_add(UC_HOOK_MEM_UNMAPPED,memory);uc.hook_add(UC_HOOK_CODE,hook)
    uc.emu_start(base+start,0,count=2000)
    assert uc.reg_read(UC_X86_REG_RIP)==sentinel
    answer=uc.reg_read(UC_X86_REG_EAX)
    return answer if answer<0x80000000 else answer-0x100000000
slot_cases=[([], -1),([0]*10,0),([1]*10,-1),([1]*6+[0]+[1]*3,6),([1]*9+[0],9),([1]*19+[0],19)]
for values,answer in slot_cases:assert run_empty_slot(modified,values)==answer
assert run_empty_slot(original,[1]*6+[0]+[1]*3)==-1
print('PASS actual GetEmptySlot loop: six-slot regression reproduced; reselection fixed through slot 20')
