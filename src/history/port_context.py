from pathlib import Path
import sys,json,struct,hashlib,bisect,collections,difflib,re
P=Path(__file__).parent;sys.path.insert(0,str(P/'python-libs'))
import pefile,capstone
M=json.loads((P/'latest-version-port.json').read_text());R=Path(M['run']);G=Path(M['game_path'])
OLD=(G/'OfflineTechUnlocks-backup/GameAssembly.original.dll').read_bytes()
NEW=Path(M['files'][0]['backup']).read_bytes()
last=json.loads((P/'latest-equal-type-first-survival-unit-drop.json').read_text(encoding='utf-8-sig'))
MOD=Path(last['files'][0]['staged']).read_bytes()
OP=pefile.PE(data=OLD);NP=pefile.PE(data=NEW);MP=pefile.PE(data=MOD);BASE=OP.OPTIONAL_HEADER.ImageBase
assert BASE==NP.OPTIONAL_HEADER.ImageBase
OI=json.loads((P/'native_index.json').read_text());NI=json.loads((R/'native_index.json').read_text())
OM=json.loads((P/'metadata_index.json').read_text());NM=json.loads((R/'metadata_index.json').read_text())
def keyed(index,metadata):
 counts={}
 for x in metadata['methods']:
  t=metadata['types'][x['type']];counts[t['image'],x['token']]=x['parameterCount']
 out=collections.defaultdict(list)
 for x in index:out[x['image'],x['type'],x['method'],counts[x['image'],x['token']]].append(x)
 return out
ok=keyed(OI,OM);nk=keyed(NI,NM)
function_candidates=collections.defaultdict(set);named_pairs=[]
for k,vs in ok.items():
 ns=nk.get(k,[])
 if len(vs)!=len(ns):continue
 for a,b in zip(vs,ns):function_candidates[a['rva']].add(b['rva']);named_pairs.append((a,b))
FUNCTIONS={a:next(iter(bs)) for a,bs in function_candidates.items() if len(bs)==1}
old_exports={s.name:s.address for s in OP.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
new_exports={s.name:s.address for s in NP.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
for name,old_rva in old_exports.items():
 if name in new_exports:FUNCTIONS[old_rva]=new_exports[name]
OLABELS=collections.defaultdict(list)
for x in OI:OLABELS[x['rva']].append(x['type']+'.'+x['method'])
OSTARTS=sorted(OLABELS);NSTARTS=sorted(set(x['rva'] for x in NI))
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);CS.detail=True
ORUNTIME=list(struct.iter_unpack('<III',OP.get_data(OP.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress,OP.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size)))
MRUNTIME=list(struct.iter_unpack('<III',MP.get_data(MP.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress,MP.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size)))
NRUNTIME=list(struct.iter_unpack('<III',NP.get_data(NP.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress,NP.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size)))
OEND={a:b for a,b,c in ORUNTIME};NEND={a:b for a,b,c in NRUNTIME}
def label(rva):
 a=OSTARTS[bisect.bisect_right(OSTARTS,rva)-1];return OLABELS[a][0]+f'+{rva-a:#x}'
def instructions(pe,start,end):return list(CS.disasm(pe.get_data(start,end-start),BASE+start))
def token(i):
 op=i.op_str
 op=re.sub(r'\[rip(?: [+-] 0x[0-9a-f]+)?\]','[rip]',op)
 if i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
  if i.operands and i.operands[0].type==capstone.CS_OP_IMM:op='@target'
 return i.mnemonic+' '+op
ALIGNMENTS={}
CALLREFS=None
def resolve_call_target(rva):
 global CALLREFS
 if CALLREFS is None:
  CALLREFS=collections.defaultdict(list)
  sec=OP.sections[1];blob=sec.get_data();at=-1
  while True:
   at=blob.find(b'\xe8',at+1)
   if at<0 or at+5>len(blob):break
   src=sec.VirtualAddress+at;target=src+5+struct.unpack_from('<i',blob,at+1)[0]
   CALLREFS[target].append(src)
 candidates=set();evidence=[]
 for src in CALLREFS.get(rva,[]):
  owner=OSTARTS[bisect.bisect_right(OSTARTS,src)-1]
  if owner not in FUNCTIONS or src>=OEND.get(owner,owner):continue
  dest_owner=FUNCTIONS[owner]
  if owner not in OEND or dest_owner not in NEND:continue
  oi=instructions(OP,owner,OEND[owner]);ni=instructions(NP,dest_owner,NEND[dest_owner])
  if [token(x) for x in oi]!=[token(x) for x in ni]:continue
  pairs={a.address-BASE:b.address-BASE for a,b in zip(oi,ni)}
  if src not in pairs:continue
  ins=next(CS.disasm(NP.get_data(pairs[src],5),BASE+pairs[src]))
  if ins.mnemonic!='call' or ins.operands[0].type!=capstone.CS_OP_IMM:continue
  candidates.add(ins.operands[0].imm-BASE);evidence.append((src,pairs[src]))
  if len(evidence)>=3:break
 assert len(candidates)==1,('Unresolved native helper',hex(rva),[hex(x) for x in candidates])
 result=next(iter(candidates));FUNCTIONS[rva]=result
 return result
def alignment(start):
 if start in ALIGNMENTS:return ALIGNMENTS[start]
 new=FUNCTIONS[start]
 oe=OEND.get(start,OSTARTS[bisect.bisect_right(OSTARTS,start)])
 ne=NEND.get(new,NSTARTS[bisect.bisect_right(NSTARTS,new)])
 oi=instructions(OP,start,oe);ni=instructions(NP,new,ne)
 ot=[token(x) for x in oi];nt=[token(x) for x in ni]
 if ot==nt:
  pairs={a.address-BASE:b.address-BASE for a,b in zip(oi,ni)}
  ALIGNMENTS[start]=(pairs,oi,ni);return ALIGNMENTS[start]
 matcher=difflib.SequenceMatcher(a=ot,b=nt,autojunk=max(len(ot),len(nt))>2000)
 pairs={}
 for a,b,n in matcher.get_matching_blocks():
  for j in range(n):pairs[oi[a+j].address-BASE]=ni[b+j].address-BASE
 ALIGNMENTS[start]=(pairs,oi,ni)
 return ALIGNMENTS[start]
def map_code(rva):
 if rva in FUNCTIONS:return FUNCTIONS[rva]
 if rva==0x1535e80:
  # Exact List<Vector3Int>.AddRange call in GenerateUnitReinforceItems.
  # This generic thunk has no named index/runtime entry of its own.
  callsite=map_code(0x1d2b62d)
  ins=next(CS.disasm(NP.get_data(callsite,5),BASE+callsite))
  assert ins.mnemonic=='call' and ins.operands[0].type==capstone.CS_OP_IMM
  FUNCTIONS[rva]=ins.operands[0].imm-BASE
  return FUNCTIONS[rva]
 if rva in OEND:return resolve_call_target(rva)
 if rva<OP.sections[1].VirtualAddress:
  # The C++ runtime section retains its layout. Verify instruction structure
  # locally; metadata globals referenced from it are mapped separately.
  a=list(CS.disasm(OP.get_data(rva,32),BASE+rva));b=list(CS.disasm(NP.get_data(rva,32),BASE+rva))
  if [token(x) for x in a]!=[token(x) for x in b]:return resolve_call_target(rva)
  return rva
 start=OSTARTS[bisect.bisect_right(OSTARTS,rva)-1]
 if start not in FUNCTIONS:raise ValueError(('No function mapping',hex(rva),label(rva)))
 if start not in OEND or rva>=OEND[start]:return resolve_call_target(rva)
 pairs,oi,ni=alignment(start)
 if rva in pairs:return pairs[rva]
 # A patch byte can lie inside an otherwise identical instruction.
 for ins in oi:
  a=ins.address-BASE
  if a<=rva<a+ins.size and a in pairs:
   new_ins=next(x for x in ni if x.address-BASE==pairs[a])
   assert ins.size==new_ins.size
   return pairs[a]+rva-a
 raise ValueError(('Unaligned instruction',hex(rva),label(rva)))
def diff_ranges(a,b,start,end):
 result=[];begin=None
 for j in range(start,end):
  if a[j]!=b[j]:
   if begin is None:begin=j
  elif begin is not None:result.append((begin,j));begin=None
 if begin is not None:result.append((begin,end))
 return result
if __name__=='__main__':
 for sec in OP.sections[:2]:
  for a,b in diff_ranges(OLD,MOD,sec.PointerToRawData,sec.PointerToRawData+sec.SizeOfRawData):
   rva=OP.get_rva_from_offset(a)
   try:new=hex(map_code(rva))
   except Exception as e:new=str(e)
   print(hex(rva),b-a,OLD[a:b].hex(),MOD[a:b].hex(),label(rva),'->',new)
 print('Mapped original functions',len(FUNCTIONS),'old indexed',len(OSTARTS),'new indexed',len(NSTARTS))
 (R/'function-rva-map.json').write_text(json.dumps(FUNCTIONS),encoding='utf8')
