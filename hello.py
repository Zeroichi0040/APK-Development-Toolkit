"""Build a new native TextView app using the reusable emitter."""
import argparse
import struct
from pathlib import Path
from dex import Dex
from manifest import manifest
from apktoolkit import build_apk

def hello_dex(package,message):
    owner="L"+package.replace(".","/")+"/MainActivity;"
    a="Landroid/app/Activity;";tv="Landroid/widget/TextView;"
    d=Dex(owner,a)
    ctor=d.method(owner,"<init>")
    on=d.method(owner,"onCreate","V","Landroid/os/Bundle;")
    superctor=d.method(a,"<init>")
    superon=d.method(a,"onCreate","V","Landroid/os/Bundle;")
    textctor=d.method(tv,"<init>","V","Landroid/content/Context;")
    settext=d.method(tv,"setText","V","Ljava/lang/CharSequence;")
    gravity=d.method(tv,"setGravity","V","I")
    size=d.method(tv,"setTextSize","V","F")
    content=d.method(a,"setContentView","V","Landroid/view/View;")
    d.literal(message)
    def init(c):
        c.invoke(0x70,superctor,0);c.emit(0x000e)
    def create(c):
        c.invoke(0x6f,superon,2,3)
        c.new(0,tv);c.invoke(0x70,textctor,0,2)
        c.string(1,message);c.invoke(0x6e,settext,0,1)
        c.const(1,17);c.invoke(0x6e,gravity,0,1)
        c.const(1,struct.unpack("<I",struct.pack("<f",28.0))[0]);c.invoke(0x6e,size,0,1)
        c.invoke(0x6e,content,2,0);c.emit(0x000e)
    d.define(ctor,1,1,1,0x10001,init)
    d.define(on,4,2,2,4,create)
    return d.build()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package",default="com.zeroichi.toolkithello")
    p.add_argument("--label",default="Toolkit Hello")
    p.add_argument("--message",default="Hello from APK Toolkit!")
    p.add_argument("--identity",type=Path,default=Path(".signing/hello"))
    p.add_argument("--output",type=Path,default=Path("ToolkitHello.apk"))
    a=p.parse_args()
    binary_manifest=manifest(a.package,a.label)
    data=build_apk(hello_dex(a.package,a.message),binary_manifest,a.output,a.identity)
    print(f"Built {a.output}: {len(data)} bytes")

if __name__=="__main__":main()
