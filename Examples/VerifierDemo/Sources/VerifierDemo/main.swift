import Foundation
import CryptoKit
import Verqod

// Offline example only. The random signing key belongs to this toy example;
// hosts must provision trusted public keys out of band for real releases.
let bytes=Data("Harmless sample".utf8)
let key=Curve25519.Signing.PrivateKey()
let now=Int64(Date().timeIntervalSince1970)
let policy=try UpdatePolicy(product:"example.demo",channel:"stable",officialBuild:true,
    publicKey:key.publicKey.rawRepresentation,installedVersion:"0.1.0",installedBuild:1,runningOS:"14.0.0",
    releaseBase:"https://example.org/releases/",assetPrefix:"Demo-",assetExtension:"aar",minimumSequence:2,checkpoint:.firstUse)
let manifest=ReleaseManifest(product:"example.demo",channel:"stable",version:"0.2.0",build:2,sequence:2,
    issuedAt:now-60,expiresAt:now+900,minimumOS:"14.0.0",
    assetURL:"https://example.org/releases/v0.2.0/Demo-0.2.0.aar",assetSize:UInt64(bytes.count),
    sha256:SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined())
let payload=try manifest.canonicalBytes()
let envelope=SignedEnvelope(keyID:policy.keyID,payload:payload,signature:try key.signature(for:ReleaseManifest.signingBytes(payload)))
guard case .available(let release)=try policy.verify(envelope:envelope.canonicalBytes(),now:now) else {
    throw UpdateError.invalidManifest
}
let checked=try ArchiveIntegrity.verify(bytes,for:release,now:now)
print("Verified signed sample release \(checked.release.manifest.version), \(checked.payload.count) harmless bytes.")
// Verification alone is not authorization to unpack or install a real app.

// The host can drain application work before handing off an update.
// This does not authenticate a helper or authorize installation.
let gate=UpdateAdmissionGate()
guard let active=gate.admit(),let drain=gate.beginDrain(),gate.admit()==nil,
      !gate.seal(drain) else { throw UpdateError.invalidTransition }
gate.finish(active)
guard gate.seal(drain),gate.cancel(drain),let next=gate.admit() else {
    throw UpdateError.invalidTransition
}
gate.finish(next)
print("Admission gate waited for active work and safely reopened.")
