# APK Development Toolkit

Experimental Python tools for generating and signing tiny Android APKs without the Android SDK, Gradle or Android Studio. Designed for constrained coding environments and local development.

## Quick start

Python 3.10+ and the cryptography package are required.

```sh
python -m pip install -r requirements.txt
python hello.py --output ToolkitHello.apk
python apktoolkit.py verify ToolkitHello.apk
python -m unittest discover -s tests -v
```

The sample builds a native TextView application with a generated DEX and binary manifest. The app name, package and ASCII message are configurable; use `python hello.py --help`. To package your own generated DEX and manifest:

```sh
python apktoolkit.py build --dex classes.dex --manifest AndroidManifest.xml --identity .signing/myapp --output MyApp.apk
```

## Modules

- `dex.py`: symbolic method/field/type references, code words, labels, branch fixups, DEX 035 assembly and checksums. Single class, instance fields, ASCII string pool; manual register allocation.
- `manifest.py`: minimal binary manifest for one launcher activity, configurable package, title, version and SDK levels.
- `apktoolkit.py`: ZIP packaging, assets API, reusable signing identity, APK Signature Scheme v2 and integrity verification.
- `hello.py`: example native application, no WebView.
- `tests/`: packaging, tamper rejection, signing identity, manifest and native generation tests.
- `AGENTS.md`: workflow for future coding sessions.

The original five experimental APKs were device-tested by the repository owner: Hello World (installed and ran), To-do (11/11), Native Calculator (17/17), Void Runner (19/19), Ashen Depths (26/26). These results apply to those original APKs, not this refactored toolkit. The original build scripts for the four larger apps were recovered and rebuilt locally; the source archive is a separate backup.

## Limitations

This is an experimental starting point, not an Android compiler or a production toolchain. It does not yet provide automatic register allocation, general Java/Python translation, resources, multiple classes, exception handlers, Android permissions, or reusable high-level UI/game systems. Host-side checks do not establish actual Android runtime compatibility. The verifier supports the toolkit's narrow single-signer, v2 RSA format rather than every valid APK.

## Signing safety

Never commit signing keys. Keep each application's original private key and certificate together in a secure location. New keys cannot update an existing installation with the same package name. The toolkit's development identities are not intended for production signing. The default sample uses a separate package name to avoid conflicting with the original Hello World.

## Roadmap

1. Preserve and generalize legacy application builders.
2. Expand emitter instruction and register validation.
3. Introduce native UI helpers, persistence, input and Canvas rendering.
4. Add a reusable game framework and decoded-DEX regression tests.
5. Test version upgrades, persistent saves, networking and more devices.
