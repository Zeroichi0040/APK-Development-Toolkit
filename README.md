# APK Development Toolkit

An experimental Python toolkit for generating and signing small Android APKs without Android SDK, Gradle or Android Studio. Intended for constrained agent execution environments and local development.

## Prior experiments (device-reported)

| App | Result |
|---|---|
| Hello World | Installed and ran |
| To-do | 11/11 |
| Native Calculator | 17/17 |
| Void Runner | 19/19 |
| Ashen Depths | 26/26 |

These results apply to the original APKs on one device, not newly rebuilt toolkit outputs.

## Architecture

- DEX emitter / application-specific instruction generation
- Binary Android manifest and APK ZIP packaging
- APK Signature Scheme v2 signing and integrity verification
- Reusable native UI and game helpers (planned)

The first priority is a reproducible packaging core and preservation of the original experiments. Higher-level abstractions should be added incrementally with regression tests.

Never commit private signing keys. Retain each app's original certificate and private key securely if future updates need to preserve installed app data. APKs built with a new key cannot update existing installations under the same package name.

The SDK-free approach is experimental and does not replace the standard Android toolchain for production development.
