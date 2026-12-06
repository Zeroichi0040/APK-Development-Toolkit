import tempfile
import unittest
from pathlib import Path
from apktoolkit import verify_dex, verify_apk, build_apk
from manifest import manifest, TEMPLATE
from hello import hello_dex

class GenerationTests(unittest.TestCase):
    def test_manifest_template(self):
        self.assertEqual(manifest("com.zeroichi.helloworld","Hello World"),TEMPLATE)
    def test_native_hello(self):
        package="com.example.hello"
        dex=hello_dex(package,"A different message")
        verify_dex(dex)
        self.assertIn(b"A different message",dex)
        self.assertIn(b"Lcom/example/hello/MainActivity;",dex)
        m=manifest(package,"A different app",version_code=2)
        self.assertIn(b"com.example.hello.MainActivity",m)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            data=build_apk(dex,m,p/"hello.apk",p/"identity")
            self.assertEqual(len(verify_apk(data)),64)
    def test_invalid_package(self):
        with self.assertRaises(ValueError):manifest("invalid/package","Hello")

if __name__=="__main__":unittest.main()
