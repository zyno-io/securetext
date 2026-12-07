import {
  generateKeyPair,
  exportPublicKey,
  importPublicKey,
  encryptPayload,
  decryptPayload,
  type CryptoVersion,
  type EncryptedPayload,
  type RecipientKeyPair,
  type RecipientPublicKey,
} from './crypto.js';
import {
  buildShareLink,
  createShareSecret,
  deriveMagicNumbers,
  parseShareHash,
  signEncryptedPayload,
  signPubkeyMessage,
  verifyEncryptedPayload,
  verifyPubkeyMessage,
} from './protocol.js';

interface WsHelloMessage { type: 'hello'; uuid: string }
interface WsPubkeyMessage { type: 'pubkey'; v?: number; key: string; mac: string }
interface WsEncmsgMessage { type: 'encmsg'; v?: number; key: string; msg: string; iv: string; mac: string }
interface WsDisconnectMessage { type: 'sdisconnect' | 'rdisconnect' }
type WsMessage = WsHelloMessage | WsPubkeyMessage | WsEncmsgMessage | WsDisconnectMessage;

function acceptsVersion(ctx: AppContext, version: number | undefined): boolean {
  if (version === (ctx.version === 2 ? 2 : undefined)) return true;
  ctx.error = 'This connection uses a different encryption version. Refresh both pages and create a new link.';
  ctx.ws.close();
  return false;
}

const MESSAGE_HANDLERS: Record<string, (ctx: AppContext, msg: WsMessage) => void | Promise<void>> = {
  hello(ctx, msg) {
    if (msg.type !== 'hello' || ctx.role !== 'sender') return;
    ctx.link = buildShareLink(location.href, msg.uuid, ctx.sharedSecret!);
  },

  async pubkey(ctx, msg) {
    if (msg.type !== 'pubkey' || ctx.role !== 'sender' || !ctx.sharedSecret ||
        !acceptsVersion(ctx, msg.v)) return;
    const attempt = ++ctx.recipientAttempt;
    ctx.publicKey = null;
    ctx.isConnected = false;
    const isValid = await verifyPubkeyMessage(ctx.version, ctx.sharedSecret, msg.key, msg.mac);
    if (attempt !== ctx.recipientAttempt) return;
    if (!isValid) {
      ctx.error = 'Failed to verify the recipient connection. Please create a new link.';
      ctx.ws.close();
      return;
    }

    const publicKey = await importPublicKey(ctx.version, msg.key);
    const magicNumbers = await deriveMagicNumbers(msg.key);
    if (attempt !== ctx.recipientAttempt) return;
    ctx.publicKey = publicKey;
    ctx.magicNumbers = magicNumbers;
    ctx.isConnected = true;
  },

  sdisconnect(ctx) {
    if (!ctx.hasFinished) {
      ctx.error = 'The sender appears to have disconnected. Please ask the sender for a new link.';
    }
  },

  rdisconnect(ctx) {
    ctx.recipientAttempt++;
    ctx.publicKey = null;
    ctx.isConnected = false;
  },

  async encmsg(ctx, msg) {
    if (msg.type !== 'encmsg' || ctx.role !== 'receiver' || !ctx.keyPair || !ctx.sharedSecret ||
        !acceptsVersion(ctx, msg.v)) return;
    ctx.receivingMessage = true;
    try {
      const payload: EncryptedPayload = { key: msg.key, msg: msg.msg, iv: msg.iv };
      const isValid = await verifyEncryptedPayload(ctx.version, ctx.sharedSecret, payload, msg.mac);
      if (!isValid) {
        ctx.error = 'Failed to verify the message. The data may have been tampered with.';
        ctx.ws.close();
        return;
      }

      ctx.message = await decryptPayload(ctx.keyPair, payload);
      ctx.hasFinished = true;
      ctx.ws.close();
    } catch (err) {
      console.error('Decryption failed:', err);
      ctx.error = 'Failed to decrypt the message. The data may have been corrupted.';
      ctx.ws.close();
    } finally {
      ctx.receivingMessage = false;
    }
  },
};

interface AppContext {
  // Reactive state
  error: string | null;
  role: 'sender' | 'receiver' | null;
  isConnected: boolean;
  link: string | null;
  magicNumbers: number[] | null;
  messageInput: string | null;
  message: string | null;
  hasFinished: boolean;
  showingAbout: boolean;

  // Internal
  ws: WebSocket;
  version: CryptoVersion;
  recipientAttempt: number;
  receivingMessage: boolean;
  publicKey: RecipientPublicKey | null;
  keyPair: RecipientKeyPair | null;
  sharedSecret: string | null;

  // Alpine magics
  $refs: Record<string, HTMLElement>;
}

export function app(): Record<string, unknown> {
  const ctx: AppContext = {
    error: null,
    role: null,
    isConnected: false,
    link: null,
    magicNumbers: null,
    messageInput: null,
    message: null,
    hasFinished: false,
    showingAbout: false,
    ws: null!,
    version: 2,
    recipientAttempt: 0,
    receivingMessage: false,
    publicKey: null,
    keyPair: null,
    sharedSecret: null,
    $refs: null!,
  };

  return {
    ...ctx,

    init(this: AppContext) {
      const baseUrl = location.protocol.replace('http', 'ws') + '//' + location.host + '/ws';
      const { senderId, sharedSecret, version, isInvalid } = parseShareHash(location.hash);
      if (isInvalid) {
        this.error = 'This link is invalid or has expired. Please ask the sender for a new link.';
        return;
      }

      this.version = version ?? 2;
      this.sharedSecret = sharedSecret ?? createShareSecret();
      const url = senderId ? `${baseUrl}?sender=${encodeURIComponent(senderId)}` : baseUrl;

      this.role = senderId ? 'receiver' : 'sender';

      this.ws = new WebSocket(url);
      this.ws.addEventListener('open', () => {
        if (this.role === 'receiver') {
          setupReceiver(this).catch(() => {
            this.error = 'Could not set up encryption. Refresh the page and try again.';
            this.ws.close();
          });
        }
      });
      this.ws.addEventListener('message', (e: MessageEvent) => onMessage(this, e));
      this.ws.addEventListener('close', (e: CloseEvent) => {
        if (this.hasFinished || this.error || this.receivingMessage) return;
        if (e.code === 4404) {
          this.error = 'This link is invalid or has expired.';
        } else if (e.code === 4409) {
          this.error = 'A receiver has already connected to this link.';
        } else if (e.code === 4429) {
          this.error = 'Too many connections. Please try again later.';
        } else {
          this.error = 'It looks like there was an issue with the connection to the server. Please refresh and try again.';
        }
      });
      this.ws.addEventListener('error', () => {
        if (this.hasFinished || this.error || this.receivingMessage) return;
        this.error = 'There was an issue connecting to the server. Please refresh the page and try again.';
      });

      window.addEventListener('hashchange', () => location.reload());
      setTimeout(() => this.$refs.message?.focus(), 100);
    },

    shareLink(this: AppContext) {
      if (navigator.share && navigator.userAgent.includes('Mobile')) {
        navigator.share({ title: 'securetext.io', url: this.link! });
      } else {
        const container = document.getElementById('link-container')!;
        container.classList.add('animate');
        setTimeout(() => container.classList.remove('animate'), 1000);
        navigator.clipboard.writeText(this.link!);
        this.$refs.message?.focus();
      }
    },

    async sendMessage(this: AppContext, e: Event) {
      e.preventDefault();
      try {
        if (!this.publicKey || !this.sharedSecret || this.messageInput === null) {
          this.error = 'The secure channel is not ready yet. Please refresh and try again.';
          return;
        }

        const publicKey = this.publicKey;
        const payload = await encryptPayload(publicKey, this.messageInput);
        const mac = await signEncryptedPayload(this.version, this.sharedSecret, payload);
        if (this.publicKey !== publicKey || this.ws.readyState !== WebSocket.OPEN) {
          this.error = 'The recipient disconnected before the message could be sent. Please create a new link.';
          return;
        }
        this.ws.send(JSON.stringify({ type: 'encmsg', v: this.version === 2 ? 2 : undefined, ...payload, mac }));
        this.hasFinished = true;
        this.ws.close();
      } catch (err) {
        console.error('Encryption failed:', err);
        this.error = 'Failed to encrypt the message. Please refresh and try again.';
      }
    },

  };
}

async function onMessage(ctx: AppContext, e: MessageEvent) {
  // The relay can close immediately after forwarding the one encrypted message.
  if (ctx.error || ctx.hasFinished || ctx.receivingMessage) return;
  let msg: WsMessage;
  try {
    msg = JSON.parse(e.data);
  } catch {
    console.error('Failed to parse message');
    return;
  }

  if (!msg || typeof msg.type !== 'string') {
    console.error('Message missing type field');
    return;
  }

  const handler = MESSAGE_HANDLERS[msg.type];
  if (handler) {
    try {
      await handler(ctx, msg);
    } catch (err) {
      console.error('Error handling message:', err);
      ctx.error = 'An error occurred while processing encrypted data. Please refresh and try again.';
      ctx.ws.close();
    }
  } else {
    console.error('Unexpected message type:', msg.type);
  }
}

async function setupReceiver(ctx: AppContext) {
  if (!ctx.sharedSecret) {
    ctx.error = 'This link is invalid or has expired. Please ask the sender for a new link.';
    ctx.ws.close();
    return;
  }

  ctx.keyPair = await generateKeyPair(ctx.version);
  const publicKey = await exportPublicKey(ctx.keyPair);
  ctx.magicNumbers = await deriveMagicNumbers(publicKey);
  const mac = await signPubkeyMessage(ctx.version, ctx.sharedSecret, publicKey);
  ctx.ws.send(JSON.stringify({ type: 'pubkey', v: ctx.version === 2 ? 2 : undefined, key: publicKey, mac }));
  ctx.isConnected = true;
}
