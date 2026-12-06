"""SDK-free APK packaging core. Python 3.10+, cryptography."""
import argparse
import datetime as dt
import hashlib
import io
import re
import struct
import zipfile
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import NameOID

def u(*v): return struct.pack("<" + "I"*len(v), *v)
def h(*v): return struct.pack("<" + "H"*len(v), *v)
def q(v): return struct.pack("<Q", v)
def lp(v): return u(len(v)) + v
def i32(b, p): return struct.unpack_from("<I", b, p)[0]
def i64(b, p): return struct.unpack_from("<Q", b, p)[0]

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def read_lp(b, p=0):
    require(p+4 <= len(b), "Truncated length")
    end = p+4+i32(b,p)
    require(end <= len(b), "Truncated payload")
    return b[p+4:end], end

def verify_dex(dex):
    require(len(dex)>=112 and dex[:8]==b"dex\n035\0", "Expected DEX 035")
    require(i32(dex,32)==len(dex) and i32(dex,36)==112, "Invalid DEX size")
    require(dex[12:32]==hashlib.sha1(dex[32:]).digest(), "Invalid DEX SHA-1")
    require(i32(dex,8)==zlib.adler32(dex[12:])&0xffffffff, "Invalid DEX checksum")

def zip_sections(data):
    # The builder emits ordinary non-ZIP64 ZIPs with no archive comment.
    end=len(data)-22
    require(end>=0 and data[end:end+4]==b"PK\x05\x06", "Unsupported ZIP EOCD")
    cd=i32(data,end+16)
    require(cd<=end and cd+i32(data,end+12)==end, "Invalid central directory")
    return cd,end

def content_digest(parts):
    chunks=[]
    for part in parts:
        for start in range(0,len(part),1048576):
            chunk=part[start:start+1048576]
            chunks.append(hashlib.sha256(b"\xa5"+u(len(chunk))+chunk).digest())
    return hashlib.sha256(b"\x5a"+u(len(chunks))+b"".join(chunks)).digest()

def identity(directory):
    """Create a development identity once, or load the existing pair."""
    directory=Path(directory)
    directory.mkdir(parents=True,exist_ok=True)
    kp=directory/"signing-key.pem"
    cp=directory/"signing-cert.der"
    require(kp.exists()==cp.exists(), "Incomplete signing identity; restore missing file")
    if kp.exists():
        key=serialization.load_pem_private_key(kp.read_bytes(),password=None)
        cert=cp.read_bytes()
    else:
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"APK Toolkit development")])
        now=dt.datetime.now(dt.timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(days=1))
            .not_valid_after(now+dt.timedelta(days=3650))
            .sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        import os
        fd=os.open(kp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        with cp.open("xb") as f: f.write(cert)
    require(isinstance(key,rsa.RSAPrivateKey) and key.key_size>=2048,"Expected RSA >=2048")
    require(x509.load_der_x509_certificate(cert).public_key().public_numbers()
            ==key.public_key().public_numbers(),"Certificate/key mismatch")
    return key,cert

def sign_v2(data,key,cert):
    cd,end=zip_sections(data)
    parts=[data[:cd],data[cd:end],data[end:]]
    alg=0x0103
    spki=key.public_key().public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    signed=lp(lp(u(alg)+lp(content_digest(parts))))+lp(lp(cert))+lp(b"")
    sig=key.sign(signed,padding.PKCS1v15(),hashes.SHA256())
    signer=lp(signed)+lp(lp(u(alg)+lp(sig)))+lp(spki)
    value=lp(lp(signer))
    pair=q(4+len(value))+u(0x7109871a)+value
    size=len(pair)+24
    block=q(size)+pair+q(size)+b"APK Sig Block 42"
    e=bytearray(parts[2]); e[16:20]=u(cd+len(block))
    return parts[0]+block+parts[1]+e

def verify_apk(data):
    """Check this toolkit's single-signer v2 format, ZIP and DEX checksums."""
    cd,end=zip_sections(data)
    require(data[cd-16:cd]==b"APK Sig Block 42","Missing v2 block")
    size=i64(data,cd-24); begin=cd-size-8
    require(begin>=0 and i64(data,begin)==size,"Invalid block size")
    require(i64(data,begin+8)==size-32 and i32(data,begin+16)==0x7109871a,
            "Unsupported signing block")
    signers,_=read_lp(data[begin+20:cd-24])
    signer,stop=read_lp(signers)
    require(stop==len(signers),"Expected one signer")
    sd,p=read_lp(signer); sigs,p=read_lp(signer,p); pub,p=read_lp(signer,p)
    require(p==len(signer),"Trailing signer data")
    sr,_=read_lp(sigs); sig,_=read_lp(sr,4)
    digs,p=read_lp(sd); certs,p=read_lp(sd,p); attrs,p=read_lp(sd,p)
    require(p==len(sd) and not attrs,"Unsupported signed attributes")
    dr,_=read_lp(digs); actual,_=read_lp(dr,4); cert,_=read_lp(certs)
    require(i32(sr,0)==i32(dr,0)==0x0103,"Unsupported signature algorithm")
    e=bytearray(data[end:]); e[16:20]=u(begin)
    require(actual==content_digest([data[:begin],data[cd:end],e]),"Digest mismatch")
    pk=x509.load_der_x509_certificate(cert).public_key()
    require(pk.public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)==pub,"Public key mismatch")
    pk.verify(sig,sd,padding.PKCS1v15(),hashes.SHA256())
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(z.testzip() is None,"ZIP CRC failure")
        verify_dex(z.read("classes.dex"))
        manifest=z.read("AndroidManifest.xml")
        require(manifest[:4]==h(3,8) and i32(manifest,4)==len(manifest),
                "Invalid binary manifest")
    return hashlib.sha256(cert).hexdigest()

def build_apk(dex,manifest,output,identity_dir,assets=None):
    verify_dex(dex)
    require(manifest[:4]==h(3,8) and i32(manifest,4)==len(manifest),
            "Expected binary Android manifest")
    raw=io.BytesIO()
    with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_DEFLATED) as z:
        def add(name,content):
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,content)
        add("AndroidManifest.xml",manifest); add("classes.dex",dex)
        for name,content in sorted((assets or {}).items()):
            require(name.startswith("assets/") and "\\" not in name
                    and all(x not in ("",".","..") for x in name.split("/")),
                    "Invalid asset path")
            add(name,content)
    data=sign_v2(raw.getvalue(),*identity(identity_dir))
    verify_apk(data)
    Path(output).write_bytes(data)
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    b=sub.add_parser("build")
    b.add_argument("--dex",type=Path,required=True)
    b.add_argument("--manifest",type=Path,required=True)
    b.add_argument("--identity",type=Path,required=True)
    b.add_argument("--output",type=Path,required=True)
    v=sub.add_parser("verify"); v.add_argument("apk",type=Path)
    a=p.parse_args()
    if a.command=="build":
        data=build_apk(a.dex.read_bytes(),a.manifest.read_bytes(),a.output,a.identity)
        print(f"Built {a.output} ({len(data)} bytes)")
    else:
        print("Valid toolkit APK v2; certificate SHA-256:",verify_apk(a.apk.read_bytes()))

if __name__=="__main__": main()
