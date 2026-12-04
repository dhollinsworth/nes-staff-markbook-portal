const encoder = new TextEncoder();
const magic = encoder.encode('NESWK001');
const saltSize = 16;
const ivSize = 12;
export const headerSize = magic.length + saltSize + ivSize;
export const tagSize = 16;
export const partSize = 64 * 1024;
export const maxParts = 512;

export function normaliseUser(user) {
  return typeof user === 'string' ? user.trim().toLowerCase() : '';
}

export async function workshopKey(cryptoApi, user, password, salt, usage) {
  const bytes = encoder.encode(JSON.stringify([normaliseUser(user), password]));
  let base;
  try {
    base = await cryptoApi.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
  } finally {
    bytes.fill(0);
  }
  return cryptoApi.subtle.deriveKey(
    {name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256'}, base,
    {name: 'AES-GCM', length: 256}, false, [usage]
  );
}

export function newHeader(cryptoApi) {
  const header = new Uint8Array(headerSize);
  header.set(magic);
  cryptoApi.getRandomValues(header.subarray(magic.length));
  return header;
}

export function parseHeader(bytes) {
  if (bytes.byteLength < headerSize || !magic.every((value, i) => bytes[i] === value)) {
    throw new Error('Unsupported bundle');
  }
  const salt = bytes.slice(magic.length, magic.length + saltSize);
  const iv = bytes.slice(magic.length + saltSize, headerSize);
  return {salt, gcm: {name: 'AES-GCM', iv, additionalData: bytes.slice(0, headerSize), tagLength: 128}};
}
