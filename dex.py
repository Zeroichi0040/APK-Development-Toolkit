"""Small symbolic DEX 035 emitter for a single class, ASCII string pool.

Callers supply explicit Dalvik instructions/register allocation. This is not a
Java/Python compiler. Code items with exceptions are not yet supported.
"""
import hashlib
import zlib
from dataclasses import dataclass
from apktoolkit import u,h,require

def leb(n):
    require(n>=0,"Negative ULEB128")
    b=bytearray()
    while n>=128:
        b.append((n&127)|128); n>>=7
    b.append(n); return bytes(b)

def short(t): return t if len(t)==1 else "L"

@dataclass(frozen=True)
class Method:
    owner: str
    name: str
    result: str="V"
    params: tuple=()

@dataclass(frozen=True)
class Field:
    owner: str
    name: str
    type: str

class Code:
    def __init__(self,strings,types,methods,fields):
        self.s,self.t,self.m,self.f=strings,types,methods,fields
        self.words=[];self.labels={};self.fix=[]
    def emit(self,*words):
        require(all(isinstance(w,int) and 0<=w<=65535 for w in words),"Invalid code word")
        self.words.extend(words)
    def invoke(self,opcode,method,*regs):
        require(opcode in (0x6e,0x6f,0x70,0x71,0x72),"Unsupported invoke")
        expected=sum(2 if p in ("J","D") else 1 for p in method.params)+(opcode!=0x71)
        require(len(regs)==expected and len(regs)<=5 and all(0<=r<16 for r in regs),"Invoke register mismatch")
        r=list(regs)+[0]*(5-len(regs))
        self.emit(opcode|(r[4]<<8)|(len(regs)<<12),self.m[method],r[0]|r[1]<<4|r[2]<<8|r[3]<<12)
    def string(self,r,s):
        require(0<=r<256,"Invalid register")
        self.emit(0x1a|r<<8,self.s[s])
    def new(self,r,t):
        require(0<=r<256,"Invalid register")
        self.emit(0x22|r<<8,self.t[t])
    def const(self,r,n):
        require(0<=r<256 and -(1<<31)<=n<1<<32,"Invalid const")
        if r<16 and -8<=n<8:self.emit(0x12|r<<8|(n&15)<<12)
        elif -32768<=n<32768:self.emit(0x13|r<<8,n&65535)
        else:self.emit(0x14|r<<8,n&65535,(n>>16)&65535)
    def label(self,name):
        require(name not in self.labels,"Duplicate label")
        self.labels[name]=len(self.words)
    def branch16(self,first_word,label):
        self.fix.append((len(self.words),label))
        self.emit(first_word,0)
    def finish(self):
        for p,label in self.fix:
            offset=self.labels[label]-p
            require(offset and -32768<=offset<=32767,"Invalid branch offset")
            self.words[p+1]=offset&65535
        return self.words

class Dex:
    def __init__(self,owner,superclass="Landroid/app/Activity;",interfaces=()):
        self.owner,self.superclass,self.interfaces=owner,superclass,tuple(interfaces)
        self.methods=set(); self.fields={}; self.strings=set(); self.bodies={}
    def method(self,owner,name,result="V",*params):
        ref=Method(owner,name,result,tuple(params));self.methods.add(ref);return ref
    def field(self,owner,name,type,access=None):
        ref=Field(owner,name,type)
        require(access is None or (owner==self.owner and not access&8),"Only instance fields defined")
        self.fields[ref]=access;return ref
    def literal(self,s):
        require(s.isascii() and "\0" not in s,"Only ASCII literals currently supported")
        self.strings.add(s);return s
    def define(self,method,regs,ins,outs,access,body):
        require(method.owner==self.owner and method in self.methods,"Foreign method definition")
        expected=sum(2 if p in ("J","D") else 1 for p in method.params)+(not access&8)
        require(ins==expected and 0<=ins<=regs<=65535 and 0<=outs<=65535,"Invalid code registers")
        self.bodies[method]=(regs,ins,outs,access,body)
    def build(self):
        methods=self.methods;fields=self.fields
        protos={(m.result,m.params) for m in methods}
        types={self.owner,self.superclass,*self.interfaces}
        for m in methods:types.update((m.owner,m.result,*m.params))
        for f in fields:types.update((f.owner,f.type))
        strings=sorted(types|self.strings|{m.name for m in methods}|{f.name for f in fields}|{short(r)+"".join(map(short,p)) for r,p in protos})
        si={s:i for i,s in enumerate(strings)}
        types=sorted(types,key=si.get);ti={s:i for i,s in enumerate(types)}
        protos=sorted(protos,key=lambda x:(ti[x[0]],tuple(map(ti.get,x[1]))));pi={p:i for i,p in enumerate(protos)}
        methods=sorted(methods,key=lambda m:(ti[m.owner],si[m.name],pi[m.result,m.params]));mi={m:i for i,m in enumerate(methods)}
        fields=sorted(fields,key=lambda f:(ti[f.owner],si[f.name],ti[f.type]));fi={f:i for i,f in enumerate(fields)}
        require(all(s.isascii() and "\0" not in s for s in strings),"ASCII string pool only")
        require(max(len(strings),len(types),len(methods),len(fields),len(protos))<=65535,"DEX pool too large")
        so=112;to=so+4*len(strings);po=to+4*len(types);fo=po+12*len(protos);mo=fo+8*len(fields);co=mo+8*len(methods);dataoff=co+32
        b=bytearray(dataoff);maps=[(0,1,0)]
        for kind,seq,off in [(1,strings,so),(2,types,to),(3,protos,po),(4,fields,fo),(5,methods,mo)]:
            if seq:maps.append((kind,len(seq),off))
        maps.append((6,1,co))
        def align():b.extend(b"\0"*((-len(b))%4))
        interfaces=tuple(sorted(self.interfaces,key=ti.get))
        params={}
        for p in [p for r,p in protos]+[interfaces]:
            if p and p not in params:
                align();params[p]=len(b);b.extend(u(len(p))+h(*map(ti.get,p)))
        if params:maps.append((0x1001,len(params),min(params.values())))
        for i,t in enumerate(types):b[to+4*i:to+4*i+4]=u(si[t])
        for i,(r,p) in enumerate(protos):b[po+12*i:po+12*i+12]=u(si[short(r)+"".join(map(short,p))],ti[r],params.get(p,0))
        for i,f in enumerate(fields):b[fo+8*i:fo+8*i+8]=h(ti[f.owner],ti[f.type])+u(si[f.name])
        for i,m in enumerate(methods):b[mo+8*i:mo+8*i+8]=h(ti[m.owner],pi[m.result,m.params])+u(si[m.name])
        codes={}
        for m in sorted(self.bodies,key=mi.get):
            regs,ins,outs,access,body=self.bodies[m]
            asm=Code(si,ti,mi,fi);body(asm);words=asm.finish()
            align();codes[m]=len(b);b.extend(h(regs,ins,outs,0)+u(0,len(words))+h(*words))
        if codes:maps.append((0x2001,len(codes),min(codes.values())))
        direct=[m for m in methods if m in codes and self.bodies[m][3]&0x1000a]
        virtual=[m for m in methods if m in codes and m not in direct]
        owned=[f for f in fields if self.fields[f] is not None]
        classdata=len(b);b.extend(leb(0)+leb(len(owned))+leb(len(direct))+leb(len(virtual)))
        last=0
        for f in owned:
            b.extend(leb(fi[f]-last)+leb(self.fields[f]));last=fi[f]
        for group in (direct,virtual):
            last=0
            for m in group:
                b.extend(leb(mi[m]-last)+leb(self.bodies[m][3])+leb(codes[m]));last=mi[m]
        maps.append((0x2000,1,classdata));stringoff=len(b)
        for i,s in enumerate(strings):
            b[so+4*i:so+4*i+4]=u(len(b));b.extend(leb(len(s))+s.encode("ascii")+b"\0")
        maps.append((0x2002,len(strings),stringoff));align();mapoff=len(b);maps.append((0x1000,1,mapoff))
        b.extend(u(len(maps)))
        for t,n,o in sorted(maps,key=lambda v:v[2]):b.extend(h(t,0)+u(n,o))
        b[co:co+32]=u(ti[self.owner],1,ti[self.superclass],params.get(interfaces,0),0xffffffff,0,classdata,0)
        b[:8]=b"dex\n035\0"
        b[32:112]=u(len(b),112,0x12345678,0,0,mapoff,len(strings),so,len(types),to,len(protos),po,len(fields),fo if fields else 0,len(methods),mo,1,co,len(b)-dataoff,dataoff)
        b[12:32]=hashlib.sha1(b[32:]).digest();b[8:12]=u(zlib.adler32(b[12:])&0xffffffff)
        return bytes(b)
