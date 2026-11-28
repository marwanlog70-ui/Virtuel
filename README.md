# MR APK MASTER — Virtual Root Lab

Android source project for one-tap, on-device static APK inspection.

## What this build actually provides
- A dark Android UI with APK picker, one-tap scan and JSON export.
- SHA-256, package/version metadata, DEX and native library inventory.
- Heuristic indicators for cryptography API references and key-shaped strings.
- No network permission; selected APK content is processed locally.
- Android app-private execution only.

## Important: Virtual Root is not real root
An ordinary APK cannot grant itself Android UID 0 or bypass Android's application sandbox. This project therefore does **not** claim to provide real root. The label “Virtual Root Lab” describes the planned isolated user-space workspace. A genuine PRoot environment would require a compatible PRoot executable plus a Linux root filesystem, which are not bundled in this starter ZIP. Even with PRoot, root is simulated inside that environment and cannot grant host-device root privileges.

## Current analyzer limitations
This is static triage, not a universal AES-key extractor. Pattern matches can be false positives. Runtime-generated keys, server-side keys, Android Keystore keys, encrypted/obfuscated strings and unsupported binary formats may not be found. The app does not bypass premium/licensing, decrypt third-party traffic, modify APKs or exploit other apps.

## Build on GitHub
1. Create a repository and upload the contents of this ZIP.
2. Push to `main` or `master`, or run **Actions → Android CI → Run workflow**.
3. Download artifact `MR-APK-MASTER-debug` from the successful workflow run.

## Build locally
Requires JDK 17, Android SDK Platform 35 and Gradle 8.x:
```bash
gradle assembleDebug
```

Package: `com.mr.apkmaster`
