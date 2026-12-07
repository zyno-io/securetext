// SPDX-License-Identifier: MIT

import { afterEach, expect, it, vi } from 'vitest';
import { app } from '../src/client/app.js';
import { encryptPayload, importPublicKey } from '../src/client/crypto.js';
import { createShareSecret, signEncryptedPayload } from '../src/client/protocol.js';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('finishes decrypting when the relay disconnects immediately after the ciphertext', async () => {
  const secret = createShareSecret();
  vi.stubGlobal('location', new URL(`https://securetext.test/#v2.sender123.${secret}`));
  vi.stubGlobal('window', new EventTarget());

  const socket = new EventTarget();
  const offers: { key: string }[] = [];
  const websocket = Object.assign(socket, {
    send(data: string) { offers.push(JSON.parse(data)); },
    close: vi.fn(),
  });
  vi.stubGlobal('WebSocket', vi.fn(function () { return websocket; }));

  const receiver = Object.assign(app(), { $refs: {} });
  const init = receiver.init as () => void;
  init.call(receiver);
  socket.dispatchEvent(new Event('open'));
  await vi.waitFor(() => expect(offers).toHaveLength(1));

  const publicKey = await importPublicKey(2, offers[0].key);
  const plaintext = 'finish after relay shutdown';
  const payload = await encryptPayload(publicKey, plaintext);
  const mac = await signEncryptedPayload(2, secret, payload);

  let resumeVerification!: () => void;
  const verificationPaused = new Promise<void>(resolve => { resumeVerification = resolve; });
  const verify = crypto.subtle.verify.bind(crypto.subtle);
  const delayed = vi.spyOn(crypto.subtle, 'verify').mockImplementationOnce(async (...args) => {
    await verificationPaused;
    return verify(...args);
  });
  socket.dispatchEvent(new MessageEvent('message', {
    data: JSON.stringify({ type: 'encmsg', v: 2, ...payload, mac }),
  }));
  await vi.waitFor(() => expect(delayed).toHaveBeenCalledOnce());
  socket.dispatchEvent(new MessageEvent('message', { data: JSON.stringify({ type: 'sdisconnect' }) }));
  socket.dispatchEvent(new Event('close'));
  expect(receiver.error).toBeNull();

  resumeVerification();
  await vi.waitFor(() => expect(receiver.message).toBe(plaintext));
  expect(receiver.error).toBeNull();
  expect(receiver.hasFinished).toBe(true);
});
