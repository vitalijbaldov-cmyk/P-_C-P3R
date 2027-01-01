# Security Policy — N0-TR4C3 Labs (`π-Cipher` / `P}_C{Ph3Я`)

## Supported Versions

Only the latest official release built from the `main` branch and signed with the official Ed25519 release key is supported with security updates.

| Version | Supported | Notes |
| --- | --- | --- |
| `v4.1.0` (C99) | :white_check_mark: | Active release (`main` branch) |
| Legacy Python (`python-version`) | :x: | Archived reference prototype |

---

## Commercial Deployment Notification

Under the **Free Commercial & Security-Notification License**, commercial use of `π-Cipher` is **free of charge**. Before deploying the Software in a commercial or production environment, please send a brief technical notice to **N0-TR4C3 Labs**:

* **Email:** `N0-TR4C3-Labs@proton.me`
* **Subject:** `[Commercial Notice] π-Cipher Deployment — <Organization Name>`

Please include:
1. Target operating systems and deployment architecture.
2. Key management method (e.g., OS Keychain / Credential Manager / Secret Service or `0600` `.key` files).

---

## Reporting a Vulnerability (Responsible Disclosure)

**Please do NOT report security vulnerabilities through public GitHub Issues.**

If you discover a cryptographic flaw, memory safety issue, side-channel leak, or keyring vulnerability, report it privately to **N0-TR4C3 Labs**:

* **Contact:** `N0-TR4C3-Labs@proton.me`
* **Subject:** `[Security Advisory] π-Cipher — <Short Description>`

### What to Include in a Report
1. Affected version (`v4.1.0`) and target platform/compiler.
2. Detailed technical description and root cause analysis.
3. Step-by-step reproduction instructions or a minimal Proof-of-Concept (PoC).

### Response Process
* We aim to acknowledge receipt of your report within **48 hours**.
* Confirmed vulnerabilities will be patched and published as a signed release with full credit to the researcher (unless anonymity is requested).

---

## Release Verification

All official binaries and domain constants (`pi.b64`) are signed with the **N0-TR4C3 Labs** Ed25519 release key (`SIGNING_KEY.pub`):

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB0tnhXKbtLeTtCKYVilwPAA1VgBYrpezMKJoBZDIRj+ pi-cipher-official-release
```
