import { Base64 } from 'js-base64';
import type { CryptoVersion, EncryptedPayload } from './crypto.js';

const HMAC_ALGORITHM = { name: 'HMAC', hash: 'SHA-256' } as const;
const encoder = new TextEncoder();
const MAGIC_NUMBER_COUNT = 3;
const SHARE_SECRET_BYTES = 32;

function toSafeBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const safeBytes = new Uint8Array(bytes.byteLength);
  safeBytes.set(bytes);
  return safeBytes;
}

function encodeBase64Url(bytes: Uint8Array): string {
  return Base64.fromUint8Array(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/u, '');
}

function decodeBase64Url(value: string): Uint8Array {
  const normalized = value
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(value.length / 4) * 4, '=');

  return Base64.toUint8Array(normalized);
}

async function importAuthKey(sharedSecret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    toSafeBytes(decodeBase64Url(sharedSecret)),
    HMAC_ALGORITHM,
    false,
    ['sign', 'verify'],
  );
}

async function signValue(sharedSecret: string, value: string): Promise<string> {
  const key = await importAuthKey(sharedSecret);
  const mac = await crypto.subtle.sign(HMAC_ALGORITHM.name, key, encoder.encode(value));
  return Base64.fromUint8Array(new Uint8Array(mac));
}

async function verifyValue(sharedSecret: string, value: string, mac: string): Promise<boolean> {
  const key = await importAuthKey(sharedSecret);
  return crypto.subtle.verify(HMAC_ALGORITHM.name, key, toSafeBytes(Base64.toUint8Array(mac)), encoder.encode(value));
}

function serializeEncryptedPayload(version: CryptoVersion, payload: EncryptedPayload): string {
  if (version === 2) return JSON.stringify([payload.key, payload.iv, payload.msg]);
  return `${payload.key}.${payload.iv}.${payload.msg}`;
}

export interface ShareLinkState {
  senderId: string | null;
  sharedSecret: string | null;
  version: CryptoVersion | null;
  isInvalid: boolean;
}

export function createShareSecret(): string {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(SHARE_SECRET_BYTES)));
}

export function buildShareLink(currentHref: string, senderId: string, sharedSecret: string): string {
  const url = new URL(currentHref);
  url.hash = `v2.${senderId}.${sharedSecret}`;
  return url.toString();
}

export function parseShareHash(hash: string): ShareLinkState {
  const trimmedHash = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!trimmedHash) {
    return { senderId: null, sharedSecret: null, version: null, isInvalid: false };
  }

  const parts = trimmedHash.split('.');
  const version = parts.length === 3 && parts[0] === 'v2' ? 2 : 1;
  const fields = version === 2 ? parts.slice(1) : parts;
  const [senderId, sharedSecret] = fields;
  if (fields.length !== 2 || !/^[0-9A-Za-z]+$/u.test(senderId) ||
      !/^[0-9A-Za-z_-]{43}$/u.test(sharedSecret)) {
    return { senderId: null, sharedSecret: null, version: null, isInvalid: true };
  }

  const secretBytes = decodeBase64Url(sharedSecret);
  if (secretBytes.length !== SHARE_SECRET_BYTES || encodeBase64Url(secretBytes) !== sharedSecret) {
    return { senderId: null, sharedSecret: null, version: null, isInvalid: true };
  }

  return { senderId, sharedSecret, version, isInvalid: false };
}

function authValue(version: CryptoVersion, value: string): string {
  return version === 2 ? `securetext.v2.${value}` : value;
}

export async function deriveMagicNumbers(publicKey: string): Promise<number[]> {
  const keyBytes = Base64.toUint8Array(publicKey);
  const digestBytes = await crypto.subtle.digest('SHA-256', toSafeBytes(keyBytes));
  const digest = new Uint8Array(digestBytes);
  return Array.from(digest.slice(0, MAGIC_NUMBER_COUNT));
}

export async function signPubkeyMessage(version: CryptoVersion, sharedSecret: string, publicKey: string): Promise<string> {
  return signValue(sharedSecret, authValue(version, `pubkey.${publicKey}`));
}

export async function verifyPubkeyMessage(version: CryptoVersion, sharedSecret: string, publicKey: string, mac: string): Promise<boolean> {
  return verifyValue(sharedSecret, authValue(version, `pubkey.${publicKey}`), mac);
}

export async function signEncryptedPayload(version: CryptoVersion, sharedSecret: string, payload: EncryptedPayload): Promise<string> {
  return signValue(sharedSecret, authValue(version, `encmsg.${serializeEncryptedPayload(version, payload)}`));
}

export async function verifyEncryptedPayload(
  version: CryptoVersion,
  sharedSecret: string,
  payload: EncryptedPayload,
  mac: string,
): Promise<boolean> {
  return verifyValue(sharedSecret, authValue(version, `encmsg.${serializeEncryptedPayload(version, payload)}`), mac);
}
