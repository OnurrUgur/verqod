# Verqod

A rootless, dependency-free update engine for native macOS apps in Swift.

## Overview

Developer preview, not for production updates. Verqod provides separately validated release authorization, manifest and payload verification, host admission/drain, native code identity, protected checkpoint, helper handoff, and transactional install/recovery primitives. An approved host integration must supply its own compiled trust policy, signed/notarized distribution, dedicated helper profile, verified startup health and safe fallback. No telemetry or third-party Swift package dependencies are required.

Try the standalone offline verifier example before integrating. Do not deploy incomplete production authorization or recovery code.

## Topics

### Host integration

- ``VerqodConfiguration``
- ``VerqodHostClient``
- ``UpdateAdmissionGate``

### Verification and recovery

- ``ReleaseManifest``
- ``ApplicationBundlePolicy``
- ``ApplicationBundleVerifier``
