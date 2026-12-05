// Seals the key of a host with the Secure Enclave of this Mac.
//
// `seal` reads the key from stdin and prints a blob that only this
// machine can open. `unseal` does the reverse. bunker-creds calls this
// program, see identity.rs.
//
// The enclave only holds P-256 keys, so it cannot hold the key itself.
// The key is encrypted for a key that lives in the enclave instead.

import CryptoKit
import Foundation
import Security

struct Sealed: Codable {
  // The enclave key, in a form that only this enclave can load.
  var enclaveKey: Data
  var ephemeralKey: Data
  var box: Data
}

func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data((message + "\n").utf8))
  exit(1)
}

func symmetricKey(_ secret: SharedSecret) -> SymmetricKey {
  secret.hkdfDerivedSymmetricKey(
    using: SHA256.self, salt: Data(), sharedInfo: Data("bunker-creds identity".utf8),
    outputByteCount: 32)
}

func seal(_ plain: Data) throws -> Data {
  // The daemon starts while nobody is logged in at the screen, so the key
  // must not need an unlocked session. It still needs the disk to have
  // been unlocked once since boot.
  guard
    let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil)
  else { fail("cannot describe the access to the enclave key") }
  let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
  let ephemeral = P256.KeyAgreement.PrivateKey()
  let secret = try ephemeral.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey)
  let box = try ChaChaPoly.seal(plain, using: symmetricKey(secret)).combined
  return try JSONEncoder().encode(
    Sealed(
      enclaveKey: enclaveKey.dataRepresentation,
      ephemeralKey: ephemeral.publicKey.rawRepresentation, box: box))
}

func unseal(_ blob: Data) throws -> Data {
  let sealed = try JSONDecoder().decode(Sealed.self, from: blob)
  let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
    dataRepresentation: sealed.enclaveKey)
  let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: sealed.ephemeralKey)
  let secret = try enclaveKey.sharedSecretFromKeyAgreement(with: ephemeral)
  return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed.box), using: symmetricKey(secret))
}

guard SecureEnclave.isAvailable else { fail("this Mac has no Secure Enclave") }
let input = FileHandle.standardInput.readDataToEndOfFile()
do {
  switch CommandLine.arguments.dropFirst().first {
  case "seal": FileHandle.standardOutput.write(try seal(input))
  case "unseal": FileHandle.standardOutput.write(try unseal(input))
  default: fail("usage: bunker-creds-seal seal|unseal")
  }
} catch {
  fail("\(error)")
}
