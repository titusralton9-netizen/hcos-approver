# hcos-approver

HCOS Approver: the fingerprint factor for the HCOS gate (phase 3B).

- One P-256 key in the phone's secure hardware (`hcos-approver-hw`). It signs **only after a
  strong biometric, every single time**, and can never be exported.
- Enrolment exports the public key plus Android's **key-attestation chain**, so the gate can
  verify the key's properties (hardware level, fingerprint-per-use) instead of trusting the app.
- The app signs exactly the request bytes the gate stored. The gate verifies against its own
  copy, so even a modified app cannot get a different build approved.

## Trust rules for this repo

- The APK is built **only** by `.github/workflows/build.yml`, started manually by the owner.
- The release signing key is created on the owner's phone (`termux/hcos-make-signing-key`) and
  exists only as this repo's secrets. Claude writes source; it never holds the signing key and
  never builds the binary.

Target: Android 11+ (minSdk 30), built against SDK 35.
