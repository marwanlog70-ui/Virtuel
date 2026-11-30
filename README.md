# MR APK MASTER V2.1 — APK Crypto Triage

Android project for local, permission-based static inspection of APK files.

## V2.1 corrections and features
- APK selection and local SHA-256 calculation.
- Package/version metadata and ZIP entry inventory.
- DEX and native `.so` library inventory.
- Recognition of common crypto algorithm and API references.
- Scans DEX/native/resource entries up to 32 MiB (the previous 6 MiB threshold could skip larger DEX or native files).
- Adds contextual candidate triage: reports whether a Hex/Base64-shaped string occurs near key/crypto-related identifiers. Raw candidate values are not exported.
- Reports oversized entries that were skipped rather than silently ignoring them.
- JSON report export.
- No network permission; analysis is performed locally on the selected file.

## How to interpret key findings
The analyzer distinguishes candidate strings from contextual signals. A string near words such as `key`, `AES`, `nonce`, or `cipher` is still only a heuristic match. It is **not** proof that the value is a cryptographic key, that it reaches a cipher operation, or that it can decrypt the selected configuration.

A confirmed key requires authorized data-flow/runtime evidence and successful cryptographic validation with the correct algorithm, key length, IV/nonce, AAD/padding, and ciphertext. AES-GCM authentication must validate successfully. This build does not claim to perform full DEX decompilation, native decompilation, runtime instrumentation, or automatic key extraction.

Keystore-protected, server-held, runtime-generated, encrypted, or obfuscated key material may not be statically recoverable. The app does not access another app's private data, bypass premium/licensing checks, or create Android root.

## Virtual Root status
This build does not provide Android root or a PRoot runtime. A genuine user-space PRoot lab requires a compatible executable and Linux root filesystem, neither bundled here.

## Build on GitHub
Push the project to `main` and use **Actions → Android CI**. Download the `MR-APK-MASTER-debug` artifact from a successful run.

## Local build
Requires JDK 17, Android SDK Platform 35 and Gradle 8.x:
```bash
gradle assembleDebug
```

Package: `com.mr.apkmaster`  
Version: `2.1.0`


## V2.2 stability fix
- APK DEX and native entries are scanned in 64 KiB chunks instead of loading entire entries into memory.
- Per-entry scan limit remains 32 MiB to protect against oversized ZIP entries.
- This reduces memory pressure that can cause Android to terminate this app or background processes.
- The analyzer does not contain code to force-stop other installed apps.
