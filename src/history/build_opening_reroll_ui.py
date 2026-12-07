"""Add a scoped one-use starting-choice reroll using the game's own generators."""
from pathlib import Path
import hashlib,json,re,struct,sys
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
from keystone import Ks,KS_ARCH_X86,KS_MODE_64
m=json.loads((P/'latest-opening-reroll-and-sturm.json').read_text());assert not m['installed'];R=Path(m['run'])
if not m['base_only']:m=json.loads((R/'base-manifest.json').read_text())
source=Path(m['files'][0]['staged']).read_bytes();pe=pefile.PE(data=source);BASE=pe.OPTIONAL_HEADER.ImageBase
ks=Ks(KS_ARCH_X86,KS_MODE_64);cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
align=lambda n,a:(n+a-1)//a*a
last=pe.sections[-1];CODE=align(last.VirtualAddress+last.Misc_VirtualSize,0x1000)
rw=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.mbrdata');STATE=rw.VirtualAddress+align(rw.Misc_VirtualSize,8)
assert STATE+0xb0<=rw.VirtualAddress+rw.SizeOfRawData and pe.get_data(STATE,0xb0)==bytes(0xb0)
names=['player','setup','update','clicked','regenerate','refresh_icons','clear_list','clone_list','cleanup','register','remove','reset','reg_original','remove_original','reset_original','exception_cleanup']
A={n:CODE+j*0x600 for j,n in enumerate(names)}
old=json.loads((P/'latest-solo-survival-rerolls.json').read_text());v=json.loads((P/'latest-version-port.json').read_text());port=json.loads((Path(v['run'])/'native-port-report.json').read_text());mapping={int(k):val for k,val in port['address_map'].items()};delta=port['custom_rva_delta']
def translate(n):
 if 0x472b000<=n<0x5180000:return n+delta
 return mapping[n]
def oldasm(s):
 def sub(match):
  n=int(match[0],0)
  if BASE<=n<BASE+0x5180000:return str(BASE+translate(n-BASE))
  if 0x100000<=n<0x5180000:return str(translate(n))
  return match[0]
 return re.sub(r'(?<![A-Za-z_0-9])(?:0x[0-9a-fA-F]+|[0-9]+)(?![A-Za-z_0-9])',sub,s)
def call(n):return f'lea rax,[r15+{n}]; call rax;'
def mem(n):return f'[r15+{STATE+n}]'
def pro(n):return f'push r15; lea r15,[rip]; sub r15,{A[n]+9}; push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; sub rsp,0x88;'
ep='add rsp,0x88; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx; pop r15; ret;'
def rip(r):
 ins=next(cs.disasm(pe.get_data(r,15),BASE+r));return ins.address+ins.size+next(o.mem.disp for o in ins.operands if o.type==capstone.CS_OP_MEM)-BASE
ACTION_TYPE=rip(0x1ab9ec3);CLICK_METHOD=rip(0x1ab9ed6)
sturm=json.loads((P/'latest-sturm.json').read_text());SOLO=sturm['functions']['solo_human']['rva']
init=json.loads((P/'latest-solo-survival-start-selection.json').read_text())['functions']['init']['asm']
# Same temporary normal-generator construction already used by the installed
# Practice-style Survival opening patch. Verify all target instructions first.
normal_ctor=30612304;normal_init=30606272
assert normal_init==0x1d303c0
normal_ctor=translate(normal_ctor) if normal_ctor in mapping else normal_ctor
normal_init=translate(normal_init) if normal_init in mapping else normal_init
# The start-selection manifest is already ported; its numeric targets are current.
numbers=[int(x) for x in re.findall(r'lea rax,\[r15\+(\d+)\]; call rax;',oldasm(init))]
normal_ctor,normal_init=numbers[3],numbers[4]
assert normal_init==0x1d39920
asm={}
asm['player']=pro('player')+f'''
 test rcx,rcx; jz no; mov rax,[rcx+0x38]; test rax,rax; jz no;
 mov rbx,[rax+0x98]; test rbx,rbx; jz no;
 mov rcx,rbx; {call(SOLO)} test al,al; jz no; mov rax,rbx; {ep}
 no: xor eax,eax; {ep}
'''
# Reuse the tested button-cloning recipe, with this window's serialized fields
# and its own Action/MethodInfo metadata, rather than cross-binding UI types.
setup=oldasm(old['functions']['setup']['asm'])
oldstate=translate(old['data_rva'])
for offset in [0x108,0x100,44,32,28,24,16,8,0]:
 newoff={0x108:0x58,0x100:0x50}.get(offset,offset)
 setup=setup.replace(f'[r15+{oldstate+offset}]',mem(newoff))
setup=setup.replace(f'push r15; lea r15,[rip]; sub r15,{translate(old["functions"]["setup"]["rva"])+9};',f'push r15; lea r15,[rip]; sub r15,{A["setup"]+9};')
setup=setup.replace(f'mov rcx,[rbx+0x40]; {call(translate(old["functions"]["solo"]["rva"]))}',f'mov rcx,rbx; {call(A["player"])}')
setup=setup.replace('[rsi+0xe0]','[rsi+0xf8]').replace('[rsi+0x118]','[rsi+0x100]')
setup=setup.replace(str(translate(old['action_type_rva'])),str(ACTION_TYPE)).replace(str(translate(old['hide_method_rva'])),str(CLICK_METHOD))
setup=setup.replace(f'[r15+{translate(old["functions"]["clicked"]["rva"])}]',f'[r15+{A["clicked"]}]')
assert str(oldstate+0x100) not in setup and str(A['clicked']) in setup
asm['setup']=setup
cleanup=oldasm(old['functions']['cleanup']['asm'])
for offset in [32,28,24,16,8,0]:cleanup=cleanup.replace(f'[r15+{oldstate+offset}]',mem(offset))
cleanup=cleanup.replace(f'sub r15,{translate(old["functions"]["cleanup"]["rva"])+9};',f'sub r15,{A["cleanup"]+9};')
asm['cleanup']=cleanup
native_update=json.loads((P/'latest-native-reroll-bonuses.json').read_text())['functions']['update']['asm']
label_part=native_update[native_update.index('lea rsi,[rsp+0x40];'):]
for offset in [16,8,0]:label_part=label_part.replace(f'[r15+{oldstate+offset}]',mem(offset))
asm['update']=pro('update')+f'''
 mov rbx,rcx; cmp qword ptr {mem(0)},rbx; jne done;
 mov rdi,qword ptr {mem(8)}; test rdi,rdi; jz done;
 mov rcx,rdi; xor edx,edx; {call(47744768)}
 mov rcx,rax; mov edx,1; xor r8d,r8d; {call(47757136)}
 mov ebp,1; sub ebp,dword ptr {mem(36)}; xor eax,eax; test ebp,ebp; cmovl ebp,eax;
 mov rcx,rdi; xor edx,edx; test ebp,ebp; setg dl; xor r8d,r8d; {call(26074096)}
 '''+label_part
asm['clear_list']=pro('clear_list')+f'''
 mov rbx,rcx; test rcx,rcx; jz done;
 mov r8d,[rbx+0x18]; test r8d,r8d; jle cleared;
 mov rcx,[rbx+0x10]; xor edx,edx; xor r9d,r9d; {call(0x21db5e0)}
 cleared: mov dword ptr [rbx+0x18],0; inc dword ptr [rbx+0x1c];
 done: {ep}
'''
asm['clone_list']=pro('clone_list')+f'''
 test rcx,rcx; jz no;
 mov rbx,rcx; xor edx,edx; {call(0x221d170)} mov rsi,rax;
 mov rcx,[rbx+0x10]; xor edx,edx; {call(0x819420)}
 mov [rsi+0x10],rax; lea rcx,[rsi+0x10]; mov rdx,rax; {call(0x3177a0)}
 mov rax,rsi; {ep} no: xor eax,eax; {ep}
'''
asm['regenerate']=pro('regenerate')+f'''
 mov rbx,rcx; mov rsi,rdx;
 mov rax,[rsi+0x30]; test rax,rax; jz no;
 mov rax,[rax+0x38]; test rax,rax; jz no;
 mov rcx,[rax]; {call(0x2ea530)} mov rdi,rax;
 mov rcx,rax; mov rdx,[rsi+0x10]; xor r8d,r8d; {call(normal_ctor)}
 mov rcx,rdi; xor edx,edx; {call(normal_init)}
 mov r13,[rdi+0x38]; test r13,r13; jz no; cmp dword ptr [r13+0x18],0; jle no;
 mov rax,[rsi+0x28]; test rax,rax; jz no;
 mov rcx,[rax+0x30]; {call(A['clone_list'])} mov r12,rax; test rax,rax; jz no;
 mov rax,[rbx+0x138]; test rax,rax; jz no;
 mov r14d,[rax+0xf0]; test r14d,r14d; js no;
 mov rax,[rsi+0x18]; test rax,rax; jz no; cmp r14d,[rax+0x18]; jae no;
 mov rax,[rax+0x10]; mov rax,[rax+r14*8+0x20]; test rax,rax; jz no;
 mov rax,[rax+0x10]; test rax,rax; jz no;
 mov eax,[rax+0x18]; test eax,eax; jle no; mov [rsp+0x40],eax;
 mov rcx,[rbx+0x50]; mov rdx,rbx; xor r8d,r8d; {call(0x1bfe9d0)}
 test rax,rax; jz no; cmp qword ptr [rax+0x18],0; jne no;
 mov rcx,[rax+0x10]; {call(A['clear_list'])}
 mov rax,[rbx+0x168]; test rax,rax; jz no;
 mov rcx,[rax+0x50]; {call(A['clear_list'])}
 mov rax,[rbx+0x168]; mov dword ptr [rax+0x68],0; mov byte ptr [rax+0x6c],0;
 mov rcx,rsi; mov rdx,rbx; mov r8,r12; mov r9,r13;
 mov eax,[rsp+0x40]; mov [rsp+0x20],eax; mov qword ptr [rsp+0x28],0;
 {call(0x1c036a0)}
 mov rcx,rsi; mov rdx,rbx; xor r8d,r8d; {call(0x1c02340)}
 mov rdi,[rsi+0x18]; mov rax,[rdi+0x10]; mov ecx,[rdi+0x18]; dec ecx;
 cmp r14d,ecx; jae no;
 mov rdx,[rax+rcx*8+0x20]; test rdx,rdx; jz no;
 mov [rax+r14*8+0x20],rdx; lea rcx,[rax+r14*8+0x20]; {call(0x3177a0)}
 mov eax,[rdi+0x18]; dec eax; mov [rdi+0x18],eax; inc dword ptr [rdi+0x1c];
 mov rcx,[rdi+0x10]; mov qword ptr [rcx+rax*8+0x20],0;
 mov rax,[rcx+r14*8+0x20]; mov rax,[rax+0x10]; {ep}
 no: xor eax,eax; {ep}
'''
asm['refresh_icons']=pro('refresh_icons')+f'''
 mov rbx,rcx; mov r13,rdx; mov rsi,[rbx+0x28]; test rsi,rsi; jz no;
 mov rdi,[rsi+0x120]; test rdi,rdi; jz no; cmp dword ptr [rdi+0x18],0; jle no;
 mov rax,[rdi+0x10]; mov rax,[rax+0x20]; test rax,rax; jz no;
 mov r12,[rax+0xd8]; test r12,r12; jz no;
 mov rcx,[rdi+0x10]; xor edx,edx; {call(0x819420)} mov r14,rax;
 mov eax,[rdi+0x18]; mov [rsp+0x48],eax;
 mov rcx,rdi; {call(A['clear_list'])}
 mov rcx,rsi; xor edx,edx; {call(0x1910290)} mov rbp,rax;
 xor edi,edi;
 destroy_old: cmp edi,[rsp+0x48]; jge create_new;
 mov r8,[r14+rdi*8+0x20]; test r8,r8; jz next_old;
 mov rcx,rbp; mov rdx,rsi; xor r9d,r9d; {call(0x18d4980)}
 next_old: inc edi; jmp destroy_old;
 create_new: xor edi,edi;
 again: cmp edi,[r13+0x18]; jge finish;
 mov rax,[r13+0x10]; mov rdx,[rax+rdi*8+0x20]; mov rcx,rsi; xor r8d,r8d;
 {call(0x19002d0)} mov rcx,rax; mov rdx,r12; xor r8d,r8d; {call(0x18dcd40)}
 inc edi; jmp again;
 finish: mov rcx,rsi; xor edx,edx; {call(0x1900060)} mov eax,1; {ep}
 no: xor eax,eax; {ep}
'''
asm['clicked']=pro('clicked')+f'''
 mov rbx,rcx; cmp qword ptr {mem(0)},rbx; jne done;
 cmp dword ptr {mem(32)},0; jne done; cmp dword ptr {mem(36)},1; jge done;
 {call(A['player'])} test rax,rax; jz done; mov rdi,rax;
 mov rax,[rbx+0x38]; test rax,rax; jz done; mov rsi,[rax+0x48]; test rsi,rsi; jz done;
 mov rcx,rsi; mov rdx,rdi; xor r8d,r8d; {call(0x1c02a50)} test al,al; jnz done;
 mov dword ptr {mem(32)},1;
 mov rcx,rdi; mov rdx,rsi; {call(A['regenerate'])} test rax,rax; jz clear;
 inc dword ptr {mem(36)};
 mov rdx,rax; mov rcx,rbx; {call(A['refresh_icons'])}
 mov rcx,rbx; {call(A['update'])}
 clear: mov dword ptr {mem(32)},0;
 done: {ep}
'''
asm['register']=pro('register')+f'mov rbx,rcx; {call(A["reg_original"])} mov rcx,rbx; {call(A["setup"])} mov rcx,rbx; {call(A["update"])} {ep}'
asm['remove']=pro('remove')+f'mov rbx,rcx; mov rbp,rdx; {call(A["cleanup"])} mov rcx,rbx; mov rdx,rbp; {call(A["remove_original"])} {ep}'
asm['reset']=pro('reset')+f'''
 mov rbx,rcx; {call(A['reset_original'])}
 mov rax,[rbx+0x10]; test rax,rax; jz done; mov rax,[rax+0x30]; test rax,rax; jz done;
 cmp dword ptr [rax+0x58],3; jne done; cmp dword ptr [rax+0x5c],0; jne done;
 mov dword ptr {mem(36)},0; mov dword ptr {mem(32)},0;
 done: {ep}
'''
asm['exception_cleanup']=f'lea r10,[rip]; sub r10,{A["exception_cleanup"]+7}; mov dword ptr [r10+{STATE+32}],0; mov eax,1; ret;'
blobs={};functions={};hooks=[]
for name,text in asm.items():
 code=bytes(ks.asm(text,addr=BASE+A[name])[0]);assert len(code)<0x600,(name,len(code))
 blobs[name]=code;functions[name]=dict(rva=A[name],bytes=len(code),asm=text)
for name,rva,wrapper,size in [('reg_original',0x1ab9d20,'register',5),('remove_original',0x1ab9f50,'remove',5),('reset_original',0x1c03480,'reset',5)]:
 stolen=pe.get_data(rva,size);ins=list(cs.disasm(stolen,BASE+rva));assert sum(x.size for x in ins)==size and all('rip' not in x.op_str for x in ins)
 blobs[name]=stolen+bytes(ks.asm(f'jmp {BASE+rva+size}',addr=BASE+A[name]+size)[0])
 functions[name]=dict(rva=A[name],bytes=len(blobs[name]),asm='Verified native prolog prefix')
 hooks.append(dict(rva=rva,target=A[wrapper],before=stolen.hex()))
payload=bytearray(0x7000)
for name,code in blobs.items():payload[A[name]-CODE:A[name]-CODE+len(code)]=code
unwind_at=0x6500;runtime=[];regs={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
for name,fn in functions.items():
 if name=='exception_cleanup':continue
 codes=[];pro_end=0
 if name.endswith('_original'):
  # Stolen prefix saves one nonvolatile register into the caller's home space.
  prefix=blobs[name][:5];z=next(cs.disasm(prefix,BASE+A[name]));assert z.mnemonic=='mov'
  register=z.operands[1].reg;regname=z.reg_name(register);offset=z.operands[0].mem.disp
  codes=[bytes([5,(regs[regname]<<4)|4])+struct.pack('<H',offset//8)];pro_end=5
 else:
  for z in cs.disasm(blobs[name],BASE+A[name]):
   end=z.address+z.size-BASE-A[name]
   if z.mnemonic=='push':codes.append(bytes([end,regs[z.op_str]<<4]))
   if z.mnemonic=='sub' and z.op_str=='rsp, 0x88':codes.append(bytes([end,1])+struct.pack('<H',17));pro_end=end;break
 packed=b''.join(reversed(codes));flags=2 if name=='clicked' else 0
 raw=bytes([1|(flags<<3),pro_end,len(packed)//2,0])+packed;raw+=bytes(-len(raw)%4)
 if flags:raw+=struct.pack('<I',A['exception_cleanup'])
 payload[unwind_at:unwind_at+len(raw)]=raw;runtime.append((A[name],A[name]+fn['bytes'],CODE+unwind_at));fn['unwind_rva']=CODE+unwind_at;unwind_at+=len(raw)
assert unwind_at<len(payload)
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3];oldrt=list(struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)));allrt=sorted(oldrt+runtime)
pdata_rva=CODE+len(payload);pdata=b''.join(struct.pack('<III',*x) for x in allrt);payload.extend(pdata)
modified=bytearray(source);rawat=last.PointerToRawData+CODE-last.VirtualAddress;assert rawat>=len(modified)
modified.extend(bytes(rawat-len(modified)));modified.extend(payload);modified.extend(bytes(-len(modified)%pe.OPTIONAL_HEADER.FileAlignment))
edits=list(m['edits'])
def edit(off,new,label,rva=None):
 oldbytes=bytes(modified[off:off+len(new)]);assert source[off:off+len(new)]==oldbytes
 modified[off:off+len(new)]=new;edits.append(dict(offset=off,rva=rva,before=oldbytes.hex(),after=new.hex(),label=label))
for h in hooks:edit(pe.get_offset_from_rva(h['rva']),bytes(ks.asm(f'jmp {BASE+h["target"]}',addr=BASE+h['rva'])[0]),'Opening UI '+str(h['rva']),h['rva'])
vsize=CODE-last.VirtualAddress+len(payload);rawsize=len(modified)-last.PointerToRawData
for off,value,label in [(last.get_field_absolute_offset('Misc_VirtualSize'),vsize,'Extend RX virtual size'),(last.get_field_absolute_offset('SizeOfRawData'),rawsize,'Extend RX raw size'),(rw.get_field_absolute_offset('Misc_VirtualSize'),STATE+0xb0-rw.VirtualAddress,'Opening-only mutable state'),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(last.VirtualAddress+vsize,pe.OPTIONAL_HEADER.SectionAlignment),'Image extent'),(pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+rawsize-last.SizeOfRawData,'Code extent')]:edit(off,struct.pack('<I',value),label)
edit(d.get_file_offset(),struct.pack('<II',pdata_rva,len(pdata)),'Relocate runtime table preserving all previous records')
check=pefile.PE(data=bytes(modified),fast_load=True)
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==allrt
assert check.get_data(STATE,0xb0)==bytes(0xb0)
for name,code in blobs.items():assert check.get_data(A[name],len(code))==code
for f in m['files']:
 target=R/'staged'/f['relative_path'];target.parent.mkdir(parents=True,exist_ok=True)
 target.write_bytes(modified if f['relative_path']=='GameAssembly.dll' else Path(f['staged']).read_bytes())
 f.update(staged=str(target),modified_sha256=hashlib.sha256(target.read_bytes()).hexdigest())
m.update(base_only=False,functions=functions,opening_state_rva=STATE,opening_rerolls=1,
 opening_action_type_rva=ACTION_TYPE,opening_click_method_rva=CLICK_METHOD,
 normal_generator_ctor_rva=normal_ctor,normal_generator_init_rva=normal_init,
 code_rva=CODE,pdata_rva=pdata_rva,edits=edits,runtime=dict(original_entries=len(oldrt),added_entries=len(runtime)),
 scope='Solo Survival: one opening officer/army reroll, and one native reinforcement reroll per round plus card bonuses. '
 'Opening uses a temporary normal officer generator, stock pairing routine, refreshed human-only pending choices '
 'and stock icon creation/cleanup. Other players and modes do not use the new button. Sturm uses normal selection '
 'odds and grants the approved 28-card bundle once, with the previous snapshot protections.')
for path in [P/'latest-opening-reroll-and-sturm.json',R/'manifest.json']:path.write_text(json.dumps(m,indent=2),encoding='utf8')
print(json.dumps(dict(staged=True,run=str(R),opening_rerolls=1,reinforcement_rerolls=1,bundle_count=28),indent=2))
