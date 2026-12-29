import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

function head(major, length) {
  return length < 24 ? Buffer.from([(major << 5) | length])
    : length < 256 ? Buffer.from([(major << 5) | 24, length])
      : Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
}

export function encodeCbor(value) {
  if (Buffer.isBuffer(value)) {
    return Buffer.concat([head(2, value.length), value]);
  }
  if (typeof value === 'number') {
    return value >= 0 ? head(0, value) : head(1, -1 - value);
  }
  if (typeof value === 'string') {
    return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  }
  return Buffer.concat([head(5, value.size), ...[...value].flatMap(([key, item]) => [encodeCbor(key), encodeCbor(item)])]);
}

const sha256 = (value) => createHash('sha256').update(value).digest();
const bytes = (value) => Buffer.from(value, 'base64url');

const ALGORITHMS = {
  ES256: () => {
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const { x, y } = pair.publicKey.export({ format: 'jwk' });
    return { ...pair, digest: 'sha256', cose: new Map([[1, 2], [3, -7], [-1, 1], [-2, bytes(x)], [-3, bytes(y)]]) };
  },
  RS256: () => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const { n, e } = pair.publicKey.export({ format: 'jwk' });
    return { ...pair, digest: 'sha256', cose: new Map([[1, 3], [3, -257], [-1, bytes(n)], [-2, bytes(e)]]) };
  },
  EdDSA: () => {
    const pair = generateKeyPairSync('ed25519');
    const { x } = pair.publicKey.export({ format: 'jwk' });
    return { ...pair, digest: null, cose: new Map([[1, 1], [3, -8], [-1, 6], [-2, bytes(x)]]) };
  }
};

/** Software authenticator producing the JSON a browser would send. */
export function createAuthenticator({ algorithm = 'ES256', origin = 'https://app.example.com', rpId = 'example.com', flags = 0x05 } = {}) {
  const { privateKey, digest, cose } = ALGORITHMS[algorithm]();
  const id = randomBytes(32);
  let counter = 0;
  let userHandle;

  const clientData = (type, challenge, overrides) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false, ...overrides }));
  const authData = (overrides, extra = Buffer.alloc(0), extraFlags = 0) => {
    const count = Buffer.alloc(4);
    count.writeUInt32BE(overrides.counter ?? counter);
    return Buffer.concat([sha256(overrides.rpId ?? rpId), Buffer.from([(overrides.flags ?? flags) | extraFlags]), count, extra]);
  };

  return {
    id: id.toString('base64url'),
    create(options, { client = {}, auth = {} } = {}) {
      userHandle = options.user.id;
      const length = Buffer.from([0, id.length]);
      const data = authData(auth, Buffer.concat([Buffer.alloc(16), length, id, encodeCbor(cose)]), 0x40);
      return {
        id: id.toString('base64url'),
        type: 'public-key',
        response: {
          clientDataJSON: clientData('webauthn.create', options.challenge, client).toString('base64url'),
          attestationObject: encodeCbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', data]])).toString('base64url'),
          transports: ['internal']
        }
      };
    },
    get(options, { client = {}, auth = {}, handle = userHandle } = {}) {
      counter += 1;
      const clientDataJSON = clientData('webauthn.get', options.challenge, client);
      const data = authData(auth);
      return {
        id: id.toString('base64url'),
        type: 'public-key',
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          authenticatorData: data.toString('base64url'),
          signature: sign(digest, Buffer.concat([data, sha256(clientDataJSON)]), privateKey).toString('base64url'),
          userHandle: handle
        }
      };
    }
  };
}
