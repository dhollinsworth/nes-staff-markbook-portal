import { headerSize, maxParts, parseHeader, partSize, tagSize, workshopKey } from './format.js';

const byId = id => document.getElementById(id);
const form = byId('login');
const userInput = byId('user');
const passwordInput = byId('password');
const signIn = byId('unlock');
const status = byId('status');
let frame;
let generation = 0;
let busy = false;

async function read(file) {
  const response = await fetch(file, {
    mode: 'same-origin', credentials: 'omit', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer'
  });
  if (!response.ok) throw new Error('Workshop unavailable');
  return response;
}

async function fetchEncryptedWorkshop() {
  const manifest = await (await read('./data/package.json')).json();
  const size = manifest.bytes;
  if (manifest.version !== 1 || !Number.isSafeInteger(size) || size <= headerSize + tagSize || size > partSize * maxParts) {
    throw new Error('Unsupported package');
  }
  const bytes = new Uint8Array(size);
  const count = Math.ceil(size / partSize);
  // Four concurrent reads avoid both sequential delays and saturating the browser.
  let next = 0;
  async function receive() {
    while (next < count) {
      const part = next++;
      const offset = part * partSize;
      const name = String(part).padStart(3, '0');
      const response = await read('./data/part-' + name + '.bin');
      const chunk = new Uint8Array(await response.arrayBuffer());
      if (chunk.length !== Math.min(partSize, size - offset)) throw new Error('Incomplete package');
      bytes.set(chunk, offset);
    }
  }
  await Promise.all(Array.from({length: Math.min(count, 4)}, receive));
  return bytes;
}

function lock(announce = true) {
  generation++;
  if (frame) {
    frame.remove();
    frame = undefined;
  }
  busy = false;
  form.reset();
  byId('session').hidden = true;
  byId('header').hidden = false;
  byId('entrance').hidden = false;
  signIn.disabled = false;
  status.textContent = announce ? 'You have signed out.' : '';
  if (announce) userInput.focus();
}

function showWorkshop(html) {
  frame = document.createElement('iframe');
  frame.setAttribute('sandbox','allow-scripts allow-popups allow-popups-to-escape-sandbox');
  frame.referrerPolicy = 'no-referrer';
  frame.title = 'NES staff markbook workshop';
  frame.srcdoc = html;
  byId('header').hidden = true;
  byId('entrance').hidden = true;
  byId('session').hidden = false;
  byId('surface').append(frame);
  byId('lock').focus();
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || frame || !form.reportValidity()) return;
  const attempt = ++generation;
  busy = true;
  signIn.disabled = true;
  const user = userInput.value;
  const password = passwordInput.value;
  passwordInput.value = '';
  status.textContent = 'Opening the workshop…';
  try {
    const encrypted = await fetchEncryptedWorkshop();
    const {salt, gcm} = parseHeader(encrypted);
    const key = await workshopKey(globalThis.crypto, user, password, salt, 'decrypt');
    let decrypted;
    try {
      decrypted = await crypto.subtle.decrypt(gcm, key, encrypted.subarray(headerSize));
    } catch {
      if (generation === attempt) {
        status.textContent = 'Check your workshop username and password, then try again.';
        passwordInput.focus();
      }
      return;
    }
    const bytes = new Uint8Array(decrypted);
    try {
      const html = await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
      if (generation === attempt) showWorkshop(html);
    } finally {
      bytes.fill(0);
    }
  } catch {
    if (generation === attempt) status.textContent = 'The workshop could not be loaded. Check your connection and try again.';
  } finally {
    if (generation === attempt) {
      busy = false;
      signIn.disabled = false;
    }
  }
});

byId('lock').addEventListener('click', () => lock());
window.addEventListener('message', event => {
  if (frame && event.source === frame.contentWindow && event.origin === 'null' && event.data === 'nes-workshop:lock') lock();
});
window.addEventListener('pagehide', () => lock(false));
if (globalThis.crypto?.subtle && typeof DecompressionStream !== 'undefined') signIn.disabled = false;
else status.textContent = 'Open this page in a current browser using HTTPS to sign in.';
