"""Minimal binary manifest generator for one launcher Activity (no permissions)."""
import base64
import re
import struct
from apktoolkit import h, u, i32, require

# String pool and XML nodes from the original device-tested Hello World.
TEMPLATE=base64.b64decode("AwAIAMQEAAABABwA/AEAABcAAAAAAAAAAAEAAHgAAAAAAAAAAAAAAAgAAAAPAAAAGgAAACoAAAA4AAAARgAAAFkAAABjAAAAkAAAAJsAAAClAAAAvwAAAMUAAADQAAAA3gAAAOwAAAD3AAAAHgEAAC4BAAA3AQAAVAEAAF8BAAAFBWxhYmVsAAQEbmFtZQAICGV4cG9ydGVkAA0NbWluU2RrVmVyc2lvbgALC3ZlcnNpb25Db2RlAAsLdmVyc2lvbk5hbWUAEBB0YXJnZXRTZGtWZXJzaW9uAAcHYW5kcm9pZAAqKmh0dHA6Ly9zY2hlbWFzLmFuZHJvaWQuY29tL2Fway9yZXMvYW5kcm9pZAAICG1hbmlmZXN0AAcHcGFja2FnZQAXF2NvbS56ZXJvaWNoaS5oZWxsb3dvcmxkAAMDMS4wAAgIdXNlcy1zZGsACwthcHBsaWNhdGlvbgALC0hlbGxvIFdvcmxkAAgIYWN0aXZpdHkAJCRjb20uemVyb2ljaGkuaGVsbG93b3JsZC5NYWluQWN0aXZpdHkADQ1pbnRlbnQtZmlsdGVyAAYGYWN0aW9uABoaYW5kcm9pZC5pbnRlbnQuYWN0aW9uLk1BSU4ACAhjYXRlZ29yeQAgIGFuZHJvaWQuaW50ZW50LmNhdGVnb3J5LkxBVU5DSEVSAAAAgAEIACQAAAABAAEBAwABARAAAQEMAgEBGwIBARwCAQFwAgEBAAEQABgAAAABAAAA/////wcAAAAIAAAAAgEQAGAAAAABAAAA//////////8JAAAAFAAUAAMAAAAAAAAA/////woAAAALAAAACAAAAwsAAAAIAAAABAAAAP////8IAAAQAQAAAAgAAAAFAAAADAAAAAgAAAMMAAAAAgEQAEwAAAABAAAA//////////8NAAAAFAAUAAIAAAAAAAAACAAAAAMAAAD/////CAAAEBgAAAAIAAAABgAAAP////8IAAAQIAAAAAMBEAAYAAAAAQAAAP//////////DQAAAAIBEAA4AAAAAQAAAP//////////DgAAABQAFAABAAAAAAAAAAgAAAAAAAAADwAAAAgAAAMPAAAAAgEQAEwAAAABAAAA//////////8QAAAAFAAUAAIAAAAAAAAACAAAAAEAAAARAAAACAAAAxEAAAAIAAAAAgAAAP////8IAAAS/////wIBEAAkAAAAAQAAAP//////////EgAAABQAFAAAAAAAAAAAAAIBEAA4AAAAAQAAAP//////////EwAAABQAFAABAAAAAAAAAAgAAAABAAAAFAAAAAgAAAMUAAAAAwEQABgAAAABAAAA//////////8TAAAAAgEQADgAAAABAAAA//////////8VAAAAFAAUAAEAAAAAAAAACAAAAAEAAAAWAAAACAAAAxYAAAADARAAGAAAAAEAAAD//////////xUAAAADARAAGAAAAAEAAAD//////////xIAAAADARAAGAAAAAEAAAD//////////xAAAAADARAAGAAAAAEAAAD//////////w4AAAADARAAGAAAAAEAAAD//////////wkAAAABARAAGAAAAAEAAAD/////BwAAAAgAAAA=")

def manifest(package, label, version_code=1, version_name="1.0", min_sdk=24, target_sdk=32):
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", package), "Invalid package")
    require(1<=version_code<=2100000000, "Invalid version code")
    require(24<=min_sdk<=target_sdk<=36, "Unsupported SDK range")
    require(label and version_name, "Empty label or version")
    old=TEMPLATE
    oldsize=i32(old,12)
    pool=old[8:8+oldsize]
    count=i32(pool,8)
    start=i32(pool,20)
    strings=[]
    for i in range(count):
        o=start+i32(pool,28+i*4)
        strings.append(pool[o+2:o+2+pool[o+1]].decode("ascii"))
    strings[11]=package
    strings[12]=version_name
    strings[15]=label
    strings[17]=package+".MainActivity"
    data=bytearray(); offsets=[]
    for s in strings:
        v=s.encode("utf-8")
        n=len(s.encode("utf-16-le"))//2
        require(n<128 and len(v)<128 and "\0" not in s,"Manifest strings limited to 127 UTF-8 bytes")
        offsets.append(len(data)); data.extend(bytes([n,len(v)])+v+b"\0")
    data.extend(b"\0"*((-len(data))%4))
    newpool=h(1,28)+u(28+4*count+len(data),count,0,0x100,28+4*count,0)+u(*offsets)+data
    nodes=bytearray(old[8+oldsize:])
    p=0
    while p<len(nodes):
        typ,head,size=struct.unpack_from("<HHI",nodes,p)
        if typ==0x102:
            attrstart,attrsize,attrcount=struct.unpack_from("<HHH",nodes,p+24)
            for j in range(attrcount):
                a=p+16+attrstart+j*attrsize
                name=i32(nodes,a+4)
                if name in (3,4,6):
                    nodes[a+16:a+20]=u({3:min_sdk,4:version_code,6:target_sdk}[name])
        p+=size
    return h(3,8)+u(8+len(newpool)+len(nodes))+newpool+nodes
