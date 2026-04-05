/**
 * CJS shim for @noble/ed25519 — used only in Jest tests.
 * Uses Node.js built-in crypto Ed25519 implementation instead of the
 * ESM-only @noble/ed25519 package, preserving the same API surface.
 */

const crypto = require("node:crypto");

// Map: privateKeyHex → { privateKey: KeyObject, publicKey: KeyObject }
const keyPairCache = new Map();

function getOrCreateKeyPair(privKeyHex) {
  if (!keyPairCache.has(privKeyHex)) {
    const kp = crypto.generateKeyPairSync("ed25519");
    keyPairCache.set(privKeyHex, kp);
  }
  return keyPairCache.get(privKeyHex);
}

const utils = {
  randomPrivateKey() {
    // Return 32 random bytes (simulates a noble-style private key)
    return crypto.randomBytes(32);
  },
};

async function getPublicKeyAsync(privKeyBytes) {
  const hex = Buffer.from(privKeyBytes).toString("hex");
  const kp = getOrCreateKeyPair(hex);
  // Extract raw 32-byte public key from SPKI DER encoding
  const spki = kp.publicKey.export({ type: "spki", format: "der" });
  return new Uint8Array(spki.slice(-32));
}

async function signAsync(msgBytes, privKeyBytes) {
  const hex = Buffer.from(privKeyBytes).toString("hex");
  const kp = getOrCreateKeyPair(hex);
  // Node crypto.sign with null algorithm = pure Ed25519
  const sig = crypto.sign(null, Buffer.from(msgBytes), kp.privateKey);
  return new Uint8Array(sig);
}

async function verifyAsync(sigBytes, msgBytes, pubKeyBytes) {
  // Find the cached key pair whose raw public key matches pubKeyBytes
  for (const [, kp] of keyPairCache) {
    const spki = kp.publicKey.export({ type: "spki", format: "der" });
    const rawPub = spki.slice(-32);
    if (Buffer.from(rawPub).equals(Buffer.from(pubKeyBytes))) {
      try {
        return crypto.verify(
          null,
          Buffer.from(msgBytes),
          kp.publicKey,
          Buffer.from(sigBytes)
        );
      } catch {
        return false;
      }
    }
  }
  return false;
}

module.exports = { utils, getPublicKeyAsync, signAsync, verifyAsync };
