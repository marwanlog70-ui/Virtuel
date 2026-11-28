# MR APK MASTER V2 — Static APK Analysis

Android project for on-device static triage of APK files.

## V2 features
- APK selection and local-only SHA-256 calculation.
- Package/version metadata and ZIP entry inventory.
- DEX and native `.so` library inventory.
- Heuristic recognition of common crypto algorithms: AES modes, RSA, 3DES, ChaCha20-Poly1305 and HMAC.
- References to crypto/key APIs including `Cipher`, `SecretKeySpec`, `SecretKeyFactory`, PBKDF2, Android Keystore, `SecureRandom`, IV/nonce parameter classes, digest and Base64 APIs.
- Reports the archive entry containing a reference and exports findings as JSON.
- Counts key-shaped Hex/Base64 candidates but intentionally withholds raw candidate values to avoid treating arbitrary strings as secrets.
- No network permission; analysis is performed locally on the selected file.

## Important interpretation
This is static string/reference scanning, not full DEX decompilation, control-flow analysis, dynamic instrumentation, or a guaranteed key extractor. A crypto API reference does not prove that the code path is used. It cannot reveal Keystore-protected, server-held, runtime-generated, encrypted or obfuscated key material. Findings must be verified by authorized deeper analysis. It does not modify APKs, bypass licensing/premium checks, or access another app's private data.

## Virtual Root status
This build does not provide Android root or a PRoot runtime. A genuine user-space PRoot lab would require a compatible executable and Linux root filesystem, neither bundled here.

## Build on GitHub
Push the project to `main` and use **Actions → Android CI**. Download the `MR-APK-MASTER-debug` artifact from a successful run.

## Local build
Requires JDK 17, Android SDK Platform 35 and Gradle 8.x:
```bash
gradle assembleDebug
```

Package: `com.mr.apkmaster`  
Version: `2.0.0`
