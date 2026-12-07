import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { Base64 } from 'js-base64';

const RSA_PARAMS: RsaHashedKeyGenParams = {
  name: 'RSA-OAEP',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};

const AES_PARAMS: AesKeyGenParams = {
  name: 'AES-GCM',
  length: 128,
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toSafeBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const safeBytes = new Uint8Array(bytes.byteLength);
  safeBytes.set(bytes);
  return safeBytes;
}

export type CryptoVersion = 1 | 2;
export type RecipientKeyPair =
  | { version: 1; keys: CryptoKeyPair }
  | { version: 2; keys: ReturnType<typeof xwing.keygen> };
export type RecipientPublicKey =
  | { version: 1; key: CryptoKey }
  | { version: 2; key: Uint8Array };

export async function generateKeyPair(version: CryptoVersion): Promise<RecipientKeyPair> {
  if (version === 2) return { version, keys: xwing.keygen() };
  const keys = await crypto.subtle.generateKey(RSA_PARAMS, true, ['encrypt', 'decrypt']);
  return { version, keys };
}

export async function exportPublicKey(keyPair: RecipientKeyPair): Promise<string> {
  if (keyPair.version === 2) return Base64.fromUint8Array(keyPair.keys.publicKey);
  const spki = await crypto.subtle.exportKey('spki', keyPair.keys.publicKey);
  return Base64.fromUint8Array(new Uint8Array(spki));
}

export async function importPublicKey(version: CryptoVersion, publicKey: string): Promise<RecipientPublicKey> {
  const keyBytes = Base64.toUint8Array(publicKey);
  if (version === 2) {
    if (keyBytes.length !== xwing.lengths.publicKey) throw new Error('Invalid X-Wing public key length');
    return { version, key: keyBytes };
  }
  const key = await crypto.subtle.importKey('spki', toSafeBytes(keyBytes), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
  return { version, key };
}

async function deriveHybridKey(secret: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', toSafeBytes(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: encoder.encode('securetext/v2/xwing/aes-256-gcm') },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptPayload(publicKey: RecipientPublicKey, message: string): Promise<EncryptedPayload> {
  let aesKey: CryptoKey;
  let wrappedKey: Uint8Array;
  if (publicKey.version === 2) {
    const { cipherText, sharedSecret } = xwing.encapsulate(publicKey.key);
    try {
      aesKey = await deriveHybridKey(sharedSecret);
    } finally {
      sharedSecret.fill(0);
    }
    wrappedKey = cipherText;
  } else {
    aesKey = await crypto.subtle.generateKey(AES_PARAMS, true, ['encrypt', 'decrypt']);
    const aesJwk = await crypto.subtle.exportKey('jwk', aesKey);
    const encryptedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey.key, encoder.encode(JSON.stringify(aesJwk)));
    wrappedKey = new Uint8Array(encryptedKey);
  }

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encryptedMessage = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, encoder.encode(message));
  return {
    key: Base64.fromUint8Array(wrappedKey),
    msg: Base64.fromUint8Array(new Uint8Array(encryptedMessage)),
    iv: Base64.fromUint8Array(iv),
  };
}

export async function decryptPayload(keyPair: RecipientKeyPair, payload: EncryptedPayload): Promise<string> {
  const encKey = Base64.toUint8Array(payload.key);
  let aesKey: CryptoKey;
  if (keyPair.version === 2) {
    const secret = xwing.decapsulate(encKey, keyPair.keys.secretKey);
    try {
      aesKey = await deriveHybridKey(secret);
    } finally {
      secret.fill(0);
    }
  } else {
    const keyBuf = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, keyPair.keys.privateKey, toSafeBytes(encKey));
    const aesJwk: JsonWebKey = JSON.parse(decoder.decode(keyBuf));
    aesKey = await crypto.subtle.importKey('jwk', aesJwk, { name: 'AES-GCM' }, false, ['decrypt']);
  }

  const iv = toSafeBytes(Base64.toUint8Array(payload.iv));
  if (iv.length !== 12) throw new Error('Invalid AES-GCM nonce length');
  const encMsg = Base64.toUint8Array(payload.msg);
  const msgBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, toSafeBytes(encMsg));
  return decoder.decode(msgBuf);
}

export interface EncryptedPayload {
  key: string;
  msg: string;
  iv: string;
}
