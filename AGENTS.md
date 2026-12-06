# Agent workflow

This repo is a reusable SDK-free Android development experiment, not an Android SDK replacement.

1. Inspect README and current implementation before building an APK.
2. Reuse the packaging core instead of duplicating signing/ZIP logic.
3. Generate a new package name for new apps. Never claim update compatibility without retaining the original signing identity, package, version metadata, and testing on Android.
4. Keep private signing keys outside version control and never paste them in chat.
5. Run host checks and distinguish cryptographic integrity, simulated DEX execution, and device testing. Do not label an app device-tested until the user tests that build.
6. Extend generic features incrementally; add regression tests for each newly supported opcode or Android API. The APK builder accepts DEX 035 and a binary manifest today; high-level native UI, games, and DEX emission remain to be generalized.
7. Do not assume chat runtime filesystem persistence. Commit reusable non-secret source and keep reproducible instructions.

The original five apps were tested by the user on one Android device. Their reported successes are historical, not evidence of correctness on other devices.
