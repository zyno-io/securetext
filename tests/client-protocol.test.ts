import { Base64 } from 'js-base64';
import { expect, it } from 'vitest';
import {
  decryptPayload,
  encryptPayload,
  exportPublicKey,
  generateKeyPair,
  importPublicKey,
} from '../src/client/crypto.js';
import {
  buildShareLink,
  createShareSecret,
  deriveMagicNumbers,
  parseShareHash,
  signEncryptedPayload,
  signPubkeyMessage,
  verifyEncryptedPayload,
  verifyPubkeyMessage,
} from '../src/client/protocol.js';

function tamper(value: string): string {
  const bytes = Base64.toUint8Array(value);
  bytes[0] ^= 1;
  return Base64.fromUint8Array(bytes);
}

it('selects the suite from the share link and preserves existing authenticated links', () => {
  const sharedSecret = createShareSecret();
  const link = buildShareLink('https://securetext.example/', 'sender123', sharedSecret);
  expect(new URL(link).hash).toBe(`#v2.sender123.${sharedSecret}`);
  expect(parseShareHash(new URL(link).hash)).toEqual({
    senderId: 'sender123',
    sharedSecret,
    version: 2,
    isInvalid: false,
  });
  expect(parseShareHash(`#sender123.${sharedSecret}`)).toEqual({
    senderId: 'sender123',
    sharedSecret,
    version: 1,
    isInvalid: false,
  });
});

it('rejects links without a full secret and links with unknown versions', () => {
  expect(parseShareHash('#legacySender').isInvalid).toBe(true);
  expect(parseShareHash('#v2.sender123.tooShort').isInvalid).toBe(true);
  expect(parseShareHash(`#v3.sender123.${createShareSecret()}`).isInvalid).toBe(true);
});

it.each([1, 2] as const)('authenticates the v%i receiver public key and payload', async (version) => {
  const sharedSecret = createShareSecret();
  const otherVersion = version === 1 ? 2 : 1;
  const receiverKeys = await generateKeyPair(version);
  const publicKey = await exportPublicKey(receiverKeys);
  const keyMAC = await signPubkeyMessage(version, sharedSecret, publicKey);
  await expect(verifyPubkeyMessage(version, sharedSecret, publicKey, keyMAC)).resolves.toBe(true);
  await expect(verifyPubkeyMessage(version, sharedSecret, tamper(publicKey), keyMAC)).resolves.toBe(false);
  await expect(verifyPubkeyMessage(otherVersion, sharedSecret, publicKey, keyMAC)).resolves.toBe(false);
  await expect(deriveMagicNumbers(publicKey)).resolves.toHaveLength(3);

  const receiverPublicKey = await importPublicKey(version, publicKey);
  const payload = await encryptPayload(receiverPublicKey, 'top secret 🔐');
  const mac = await signEncryptedPayload(version, sharedSecret, payload);
  await expect(verifyEncryptedPayload(version, sharedSecret, payload, mac)).resolves.toBe(true);
  await expect(verifyEncryptedPayload(otherVersion, sharedSecret, payload, mac)).resolves.toBe(false);
  for (const field of ['key', 'iv', 'msg'] as const) {
    await expect(verifyEncryptedPayload(version, sharedSecret, { ...payload, [field]: tamper(payload[field]) }, mac))
      .resolves.toBe(false);
  }
  await expect(decryptPayload(receiverKeys, payload)).resolves.toBe('top secret 🔐');

  if (version === 2) {
    expect(Base64.toUint8Array(publicKey)).toHaveLength(1216);
    expect(Base64.toUint8Array(payload.key)).toHaveLength(1120);
    await expect(decryptPayload(receiverKeys, { ...payload, key: tamper(payload.key) })).rejects.toThrow();
    const otherKeys = await generateKeyPair(version);
    await expect(decryptPayload(otherKeys, payload)).rejects.toThrow();
  }
});
