"""Relocate every archived native mod onto the new vanilla DLL, preserving its code."""
from port_context import *
from capstone.x86_const import X86_REG_RIP,X86_REG_R15

CUSTOM=OP.OPTIONAL_HEADER.SizeOfImage
DELTA=NP.OPTIONAL_HEADER.SizeOfImage-CUSTOM
assert DELTA==0xd000
def manifest(name):return json.loads((P/name).read_text(encoding='utf-8-sig'))
reroll=manifest('latest-solo-survival-rerolls.json')
selection=manifest('latest-solo-survival-start-selection.json')
variants=manifest('latest-all-survival-upgrade-variants.json')
first=manifest('latest-first-owned-survival-unit-drop.json')
equal=manifest('latest-equal-type-first-survival-unit-drop.json')
guarantee=manifest('latest-guaranteed-equipment-expansion.json')

# Exact native overwrite spans from the existing patch manifests.
hooks={}
for e in manifest('ui-fix-build.json')['edits']:
 if e['offset']>=OP.OPTIONAL_HEADER.SizeOfHeaders:hooks[OP.get_rva_from_offset(e['offset'])]=len(bytes.fromhex(e['after']))
hooks[0x1ca1e0c]=5
hooks[int(guarantee['hook_rva'],16)]=6
for m in [reroll,selection,first,equal]:
 for h in m['hooks']:hooks[h['rva']]=len(bytes.fromhex(h['stolen']))
hooks[variants['hook']['rva']]=5
allowed_old=set()
for rva,size in hooks.items():allowed_old.update(range(OP.get_offset_from_rva(rva),OP.get_offset_from_rva(rva)+size))
for sec in OP.sections[:2]:
 for a,b in diff_ranges(OLD,MOD,sec.PointerToRawData,sec.PointerToRawData+sec.SizeOfRawData):
  assert all(x in allowed_old for x in range(a,b)),('Uninventoried native edit',hex(OP.get_rva_from_offset(a)))

# Runtime entries enumerate all larger custom functions. Add leaf UI guards,
# the guarantee helper, and the old reroll entry trampolines explicitly.
ranges={a:b for a,b,c in MRUNTIME if a>=CUSTOM}
for start in [CUSTOM,CUSTOM+0x40,CUSTOM+0x80]:
 for ins in CS.disasm(MP.get_data(start,0x180),BASE+start):
  external_jump=ins.mnemonic=='jmp' and ins.operands[0].type==capstone.CS_OP_IMM and ins.operands[0].imm-BASE<CUSTOM
  if (start!=CUSTOM+0x80 and ins.mnemonic=='ret') or (start==CUSTOM+0x80 and external_jump):
   ranges[start]=ins.address+ins.size-BASE;break
 else:raise AssertionError(('Cannot locate leaf-helper end',hex(start)))
for name,tr in reroll['original_trampolines'].items():
 hook=next(h for h in reroll['hooks'] if h['target']==reroll['functions'][name]['rva'])
 ranges[tr]=tr+len(bytes.fromhex(hook['stolen']))+5

required=set()
for start,end in ranges.items():
 for ins in instructions(MP,start,end):
  for operand in ins.operands:
   if operand.type==capstone.CS_OP_MEM:
    if operand.mem.base==X86_REG_RIP:required.add(ins.address+ins.size+operand.mem.disp-BASE)
    elif operand.mem.base==X86_REG_R15 and operand.mem.disp>0x10000:required.add(operand.mem.disp)
   elif operand.type==capstone.CS_OP_IMM and BASE<=operand.imm<BASE+MP.OPTIONAL_HEADER.SizeOfImage:required.add(operand.imm-BASE)
data_required={r for r in required if r<CUSTOM and r>=OP.sections[2].VirtualAddress}

# Map metadata/global slots by their old references in unchanged logical
# methods, rather than assuming one data-section displacement for the update.
global_candidates=collections.defaultdict(set);global_sources=collections.defaultdict(list)
# These are the exact original reference sites used by each mod builder, in
# the same logical native functions. Broad similarity matches in unrelated
# changed methods can be ambiguous, so they are deliberately not used.
for src in [0x1aa8e80,0x1aa8e93,0x18b27c2,0x1d2d379,0x1d2b620]:
 dest=map_code(src);a=next(CS.disasm(OP.get_data(src,15),BASE+src));b=next(CS.disasm(NP.get_data(dest,15),BASE+dest))
 assert token(a)==token(b) and a.size==b.size
 oa=next(x for x in a.operands if x.type==capstone.CS_OP_MEM and x.mem.base==X86_REG_RIP)
 ob=next(x for x in b.operands if x.type==capstone.CS_OP_MEM and x.mem.base==X86_REG_RIP)
 target=a.address+a.size+oa.mem.disp-BASE;new_target=b.address+b.size+ob.mem.disp-BASE
 global_candidates[target].add(new_target);global_sources[target].append([src,dest])
GLOBALS={}
for rva in data_required:
 candidates=global_candidates[rva]
 assert len(candidates)==1,('Ambiguous metadata/global mapping',hex(rva),[hex(x) for x in candidates])
 GLOBALS[rva]=next(iter(candidates))
print('Resolved exact metadata references:',len(GLOBALS),flush=True)

address_map={}
def map_rva(rva):
 if rva>=CUSTOM:
  assert rva<MP.OPTIONAL_HEADER.SizeOfImage
  result=rva+DELTA
 elif rva in GLOBALS:result=GLOBALS[rva]
 else:result=map_code(rva)
 address_map[rva]=result;return result

def patch_int(buf,offset,size,value,signed):
 buf[offset:offset+size]=int(value).to_bytes(size,'little',signed=signed)

def relocate(code,old_rva,new_rva):
 result=bytearray(code)
 for ins in CS.disasm(code,BASE+old_rva):
  local=ins.address-BASE-old_rva;new_ip=BASE+new_rva+local
  for operand in ins.operands:
   if operand.type==capstone.CS_OP_MEM:
    if operand.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+operand.mem.disp-BASE
     value=BASE+map_rva(target)-(new_ip+ins.size)
     patch_int(result,local+ins.disp_offset,ins.disp_size,value,True)
    elif operand.mem.base==X86_REG_R15 and operand.mem.disp>0x10000:
     patch_int(result,local+ins.disp_offset,ins.disp_size,map_rva(operand.mem.disp),True)
   elif operand.type==capstone.CS_OP_IMM:
    if ins.mnemonic=='sub' and ins.op_str.startswith('r15,') and operand.imm>=CUSTOM:
     patch_int(result,local+ins.imm_offset,ins.imm_size,map_rva(operand.imm),True)
    elif BASE<=operand.imm<BASE+MP.OPTIONAL_HEADER.SizeOfImage:
     target=BASE+map_rva(operand.imm-BASE)
     if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):target-=new_ip+ins.size
     patch_int(result,local+ins.imm_offset,ins.imm_size,target,ins.imm_size<8)
 return bytes(result)

modified=bytearray(NEW)
raw_delta=len(NEW)-len(OLD)
modified.extend(MOD[len(OLD):])
for s in MP.sections[len(OP.sections):]:
 header=NP.sections[-1].get_file_offset()+40*(1+list(MP.sections[len(OP.sections):]).index(s))
 assert header+40<=NP.sections[0].PointerToRawData and NEW[header:header+40]==bytes(40)
 row=bytearray(s.__pack__())
 struct.pack_into('<I',row,12,s.VirtualAddress+DELTA)
 struct.pack_into('<I',row,20,s.PointerToRawData+raw_delta)
 modified[header:header+40]=row
def new_offset(old_rva):return MP.get_offset_from_rva(old_rva)+raw_delta
for start,end in ranges.items():
 print('Relocating routine',hex(start),flush=True)
 before=MP.get_data(start,end-start);after=relocate(before,start,start+DELTA)
 assert len(before)==len(after)
 modified[new_offset(start):new_offset(start)+len(after)]=after

native_edits=[];allowed_new=set()
for start,size in sorted(hooks.items()):
 dest=map_code(start)
 before=OP.get_data(start,size);current=NP.get_data(dest,size)
 expected=relocate(before,start,dest)
 assert expected==current,('Updated overwrite span differs',hex(start),label(start),expected.hex(),current.hex())
 patched=relocate(MP.get_data(start,size),start,dest)
 off=NP.get_offset_from_rva(dest);modified[off:off+size]=patched;allowed_new.update(range(off,off+size))
 native_edits.append(dict(old_rva=start,new_rva=dest,size=size,original=current.hex(),patched=patched.hex(),label=label(start)))

# Keep the entire updated runtime table, and relocate all custom unwind rows.
custom_runtime=[(a+DELTA,b+DELTA,c+DELTA) for a,b,c in MRUNTIME if a>=CUSTOM]
for a,b,c in custom_runtime:
 flags=modified[(MP.get_offset_from_rva(c-DELTA)+raw_delta)]>>3
 assert flags==0,('Unexpected custom language handler',hex(a),flags)
last=MP.sections[-1]
extra_rva=last.VirtualAddress+DELTA+last.SizeOfRawData
extra=bytearray()
# Supply proper unwind entries for the existing reroll entry trampolines.
registers={'rbx':3,'rbp':5,'rsi':6,'rdi':7,'r12':12,'r13':13,'r14':14,'r15':15}
for name,tr in reroll['original_trampolines'].items():
 hook=next(h for h in reroll['hooks'] if h['target']==reroll['functions'][name]['rva'])
 stolen=bytes.fromhex(hook['stolen']);codes=[]
 for ins in CS.disasm(stolen,BASE+tr):
  end=ins.address+ins.size-BASE-tr
  if ins.mnemonic=='push':codes.append((end,(registers[ins.op_str]<<4)))
  if ins.mnemonic=='sub' and ins.op_str.startswith('rsp,'):
   amount=ins.operands[1].imm;assert 8<=amount<=128 and amount%8==0
   codes.append((end,((amount//8-1)<<4)|2))
 packed=b''.join(bytes(x) for x in reversed(codes))
 unwind=bytes([1,len(stolen),len(codes),0])+packed;unwind+=b'\0'*(-len(unwind)%4)
 custom_runtime.append((tr+DELTA,ranges[tr]+DELTA,extra_rva+len(extra)))
 extra.extend(unwind)
extra.extend(bytes(-len(extra)%4))
runtime=sorted(NRUNTIME+custom_runtime)
pdata_rva=extra_rva+len(extra);pdata=b''.join(struct.pack('<III',*x) for x in runtime);extra.extend(pdata)
vextra=len(extra);extra.extend(bytes(-len(extra)%NP.OPTIONAL_HEADER.FileAlignment));modified.extend(extra)
last_header=NP.sections[-1].get_file_offset()+40*4
struct.pack_into('<I',modified,last_header+8,last.SizeOfRawData+vextra)
struct.pack_into('<I',modified,last_header+16,last.SizeOfRawData+len(extra))
struct.pack_into('<H',modified,NP.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(MP.sections))
align=lambda n,a:(n+a-1)//a*a
struct.pack_into('<I',modified,NP.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(extra_rva+vextra,0x1000))
struct.pack_into('<I',modified,NP.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),NP.OPTIONAL_HEADER.SizeOfCode+len(modified)-len(NEW))
struct.pack_into('<II',modified,NP.OPTIONAL_HEADER.DATA_DIRECTORY[3].get_file_offset(),pdata_rva,len(pdata))
check=pefile.PE(data=bytes(modified))
for start,end in ranges.items():
 assert check.get_data(start+DELTA,end-start)==relocate(MP.get_data(start,end-start),start,start+DELTA)
assert list(struct.iter_unpack('<III',check.get_data(pdata_rva,len(pdata))))==runtime
for sec in NP.sections:
 assert all(NEW[j]==modified[j] or j in allowed_new for j in range(sec.PointerToRawData,sec.PointerToRawData+sec.SizeOfRawData))
path=R/'staged/GameAssembly.dll';path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(modified)
report=dict(staged=str(path),modified_sha256=hashlib.sha256(modified).hexdigest(),custom_rva_delta=DELTA,
 native_edits=native_edits,custom_functions=len(ranges),custom_runtime_entries=len(custom_runtime),
 updated_native_runtime_entries_preserved=len(NRUNTIME),metadata_global_map=GLOBALS,
 metadata_global_source_references=global_sources,address_map=address_map,
 relocated_ranges=[dict(old_start=a,new_start=a+DELTA,size=b-a) for a,b in ranges.items()],
 validation=dict(all_native_mod_differences_inventoried=True,all_native_overwrite_spans_verified=True,
  updated_native_code_preserved_outside_hooks=True,custom_instructions_relocated_without_size_changes=True,
  original_updated_exception_table_preserved=True,custom_unwind_entries_validated=True))
(R/'native-port-report.json').write_text(json.dumps(report,indent=2),encoding='utf8')
print(json.dumps({k:report[k] for k in ['staged','modified_sha256','custom_rva_delta','custom_functions','custom_runtime_entries','updated_native_runtime_entries_preserved','metadata_global_map','validation']},indent=2))
