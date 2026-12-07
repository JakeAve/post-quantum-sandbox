import {
  aesKey, type Header, kems, open, ratchetReceive, ratchetSend, ratchetSession, seal, startRatchet, x25519,
} from './crypto.ts';

type Who = 'Alice' | 'Bob';
type Mode = 'x25519' | keyof typeof kems | 'hybrid-fs' | 'hybrid-ratchet';
type Variant = 'static' | 'fs' | 'ratchet';
type Step = [label: string, run: () => void | Promise<void>];
type Pair = { publicKey: Uint8Array; secretKey: Uint8Array };

const $ = <T extends Element = HTMLElement>(sel: string) => document.querySelector<T>(sel)!;
const panel = (who: Who, sel: string) => $(`[data-who="${who}"] ${sel}`);
const mode = $<HTMLSelectElement>('#mode');
const stepButton = $<HTMLButtonElement>('#step');

const explain: Record<Mode, string> = {
  x25519:
    'Both make a key pair and publish the public half. Each combines their own secret key with the other public key. Shor breaks this: a recorded public key is enough.',
  'ml-kem-768':
    'Only Alice makes a key pair. Bob never does: he encapsulates to her public key, which gives him a random secret plus a ciphertext only she can open.',
  hybrid:
    'Same steps as ML-KEM, but the key and ciphertext each carry an ML-KEM part and an X25519 part, and both secrets are hashed into one. An attacker has to break both.',
  'hybrid-fs':
    "Same hybrid exchange, but Alice's key pair and the shared secret are thrown away as soon as they're used, and every message gets its own key from a one-way chain. Stealing a device later doesn't reveal earlier messages.",
  'hybrid-ratchet':
    'Forward secrecy, plus recovery after a theft: whenever the conversation changes direction, the sender encapsulates to the other side\'s latest public key and attaches a new one of their own. Watch the wire: only the first message of a turn carries the extra 2 KB.',
};

type Session = {
  send: () => Promise<{ key: CryptoKey; header?: Header }>;
  receive: (header?: Header) => Promise<CryptoKey>;
};

let sessions: Partial<Record<Who, Session>> = {};
// One message at a time, so two quick sends can't step the same chain at once.
let queue = Promise.resolve();
let steps: Step[] = [];

const hex = (b: Uint8Array) => {
  const s = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${s.length > 64 ? `${s.slice(0, 64)}…` : s} (${b.length} bytes)`;
};

function add(parent: Element, tag: string, text: string) {
  const el = document.createElement(tag);
  el.textContent = text;
  parent.append(el);
  return el;
}

function show(who: Who, name: string, value: Uint8Array) {
  add(panel(who, 'dl'), 'dt', name);
  return add(panel(who, 'dl'), 'dd', hex(value));
}

const wire = (what: string, value: Uint8Array) => add($('#wire'), 'li', `${what}: ${hex(value)}`);

async function staticSession(secret: Uint8Array): Promise<Session> {
  const key = await aesKey(secret);
  return { send: async () => ({ key }), receive: async () => key };
}

async function forwardSecretSession(who: Who, secret: Uint8Array): Promise<Session> {
  const session = await ratchetSession(secret, who, who === 'Alice' ? 'Bob' : 'Alice');
  const sendView = show(who, 'Send chain key (replaced after every message sent)', session.chains.send);
  const receiveView = show(who, 'Receive chain key (replaced after every message received)', session.chains.receive);
  return {
    send: async () => {
      const key = await session.send();
      sendView.textContent = hex(session.chains.send);
      return { key };
    },
    receive: async () => {
      const key = await session.receive();
      receiveView.textContent = hex(session.chains.receive);
      return key;
    },
  };
}

async function ratchetingSession(
  who: Who,
  secret: Uint8Array,
  keys: Parameters<typeof startRatchet>[3],
): Promise<Session> {
  const peer = who === 'Alice' ? 'Bob' : 'Alice';
  const state = await startRatchet(secret, who, peer, keys);
  const root = show(who, 'Root key (fresh secret mixed in at every ratchet)', state.root);
  const send = show(who, 'Send chain key', state.send);
  const receive = show(who, 'Receive chain key', state.receive);
  add(panel(who, 'dl'), 'dt', 'Ratchet');
  const turn = add(panel(who, 'dl'), 'dd', '');
  const render = () => {
    root.textContent = hex(state.root);
    send.textContent = hex(state.send);
    receive.textContent = hex(state.receive);
    turn.textContent = state.peerKey
      ? `holding ${peer}'s unused public key: my next message ratchets`
      : `holding my secret key until ${peer} uses it`;
  };
  render();
  return {
    send: async () => {
      const result = await ratchetSend(state);
      render();
      return result;
    },
    receive: async (header) => {
      const key = await ratchetReceive(state, header);
      render();
      return key;
    },
  };
}

async function ready(who: Who, secret: Uint8Array, variant: Variant = 'static', keys?: Parameters<typeof startRatchet>[3]) {
  const secretView = show(who, 'Shared secret (never sent)', secret);
  if (variant !== 'static') secretView.textContent = 'deleted after deriving the chain keys';
  sessions[who] =
    variant === 'ratchet' ? await ratchetingSession(who, secret, keys!)
    : variant === 'fs' ? await forwardSecretSession(who, secret)
    : await staticSession(secret);
  panel(who, 'input').toggleAttribute('disabled', false);
  panel(who, 'button').toggleAttribute('disabled', false);
}

function keygen(who: Who, kem: { keygen(): { publicKey: Uint8Array; secretKey: Uint8Array } }) {
  const pair = kem.keygen();
  show(who, 'Secret key (never sent)', pair.secretKey);
  show(who, 'Public key', pair.publicKey);
  wire(`${who}'s public key`, pair.publicKey);
  return pair;
}

function x25519Steps(): Step[] {
  let alice: Pair;
  let bob: Pair;
  return [
    ['Alice: create key pair', () => { alice = keygen('Alice', x25519); }],
    ['Bob: create key pair', () => { bob = keygen('Bob', x25519); }],
    ['Both: derive shared secret', async () => {
      await ready('Alice', x25519.getSharedSecret(alice.secretKey, bob.publicKey));
      await ready('Bob', x25519.getSharedSecret(bob.secretKey, alice.publicKey));
    }],
  ];
}

function kemSteps(kem: (typeof kems)[keyof typeof kems], variant: Variant = 'static'): Step[] {
  let alice: Pair;
  let bobRatchet: Pair | undefined;
  let cipherText: Uint8Array;
  return [
    ['Alice: create key pair', () => { alice = keygen('Alice', kem); }],
    ["Bob: encapsulate to Alice's public key", async () => {
      const result = kem.encapsulate(alice.publicKey);
      cipherText = result.cipherText;
      wire("Bob's KEM ciphertext", cipherText);
      if (variant === 'ratchet') {
        bobRatchet = kem.keygen();
        wire("Bob's first ratchet public key", bobRatchet.publicKey);
      }
      await ready('Bob', result.sharedSecret, variant, bobRatchet && { secretKey: bobRatchet.secretKey });
    }],
    ['Alice: decapsulate', async () => {
      const secret = kem.decapsulate(cipherText, alice.secretKey);
      if (variant !== 'static') {
        // Keeping this would let a thief decapsulate the recorded ciphertext and rebuild every chain.
        alice.secretKey.fill(0);
        panel('Alice', 'dd').textContent = 'deleted after decapsulating';
      }
      await ready('Alice', secret, variant, bobRatchet && { peerKey: bobRatchet.publicKey });
    }],
  ];
}

function nextLabel() {
  stepButton.textContent = steps[0]?.[0] ?? 'Key exchange done, send a message';
  stepButton.disabled = !steps.length;
}

function reset() {
  const m = mode.value as Mode;
  sessions = {};
  steps = m === 'x25519' ? x25519Steps() : m === 'hybrid-fs' ? kemSteps(kems.hybrid, 'fs')
    : m === 'hybrid-ratchet' ? kemSteps(kems.hybrid, 'ratchet')
    : kemSteps(kems[m]);
  $('#explain').textContent = explain[m];
  document.querySelectorAll('dl, ul, #wire').forEach((el) => el.replaceChildren());
  document.querySelectorAll('section :is(input, button)').forEach((el) => el.toggleAttribute('disabled', true));
  document.querySelectorAll('form').forEach((f) => f.reset());
  nextLabel();
}

stepButton.addEventListener('click', async () => {
  stepButton.disabled = true;
  await steps.shift()![1]();
  nextLabel();
});

for (const from of ['Alice', 'Bob'] as const) {
  const to = from === 'Alice' ? 'Bob' : 'Alice';
  panel(from, 'form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const input = panel(from, 'input') as HTMLInputElement;
    const text = input.value;
    // Alice can't read Bob's messages until she has decapsulated.
    const sender = sessions[from];
    const recipient = sessions[to];
    if (!sender || !recipient) return alert(`${to} doesn't have the shared secret yet.`);
    input.value = '';
    queue = queue.then(async () => {
      const { key, header } = await sender.send();
      const msg = await seal(key, from, text, header);
      if (header) {
        wire(`${from} → ${to}, RATCHET ciphertext`, header.cipherText);
        wire(`${from} → ${to}, RATCHET new public key`, header.publicKey);
      }
      wire(`${from} → ${to}, nonce`, msg.nonce);
      wire(`${from} → ${to}, AES-GCM ciphertext`, msg.data);
      add(panel(from, 'ul'), 'li', `Me: ${text}`);
      add(panel(to, 'ul'), 'li', `${from}: ${await open(await recipient.receive(header), from, msg, header)}`);
    });
  });
}

mode.addEventListener('change', reset);
$('#reset').addEventListener('click', reset);
reset();
