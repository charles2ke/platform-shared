import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords, updateRecord } from '../shared/record-store.js';
import { decodeCbor } from './cbor.js';

const FLAG = { USER_PRESENT: 0x01, USER_VERIFIED: 0x04, BACKUP_ELIGIBLE: 0x08, BACKED_UP: 0x10, ATTESTED: 0x40 };
const MAX_FIELD_LENGTH = 32_768;

/**
 * @typedef {{id: string, subject: string, name?: string, publicKey: Record<string, any>, signCount: number, transports: string[], backupEligible: boolean, backedUp: boolean, createdAt: string, lastUsedAt?: string}} Passkey
 * @typedef {{id: string, name?: string, transports: string[], backedUp: boolean, createdAt: string, lastUsedAt?: string}} PasskeySummary
 * @typedef {{id: string, type: string, response: Record<string, any>, [key: string]: any}} PublicKeyCredentialJson The browser credential's `toJSON()`.
 */

const sha256 = (value) => createHash('sha256').update(value).digest();
const sameBytes = (a, b) => a.length === b.length && timingSafeEqual(a, b);

function invalid(message, status = 400) {
  return createError('AUTH_INVALID_PASSKEY', message, { status });
}

function decodeField(value, name) {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_FIELD_LENGTH || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw invalid(`Passkey ${name} is missing or malformed`);
  }
  return Buffer.from(value, 'base64url');
}

/** COSE key -> JWK, for the three algorithms offered at registration. */
function coseToJwk(cose) {
  if (!(cose instanceof Map)) {
    throw invalid('Passkey public key is malformed');
  }
  const [kty, alg] = [cose.get(1), cose.get(3)];
  const field = (label) => {
    const value = cose.get(label);
    if (!Buffer.isBuffer(value)) {
      throw invalid('Passkey public key is malformed');
    }
    return value.toString('base64url');
  };
  if (kty === 2 && alg === -7 && cose.get(-1) === 1) {
    return { kty: 'EC', crv: 'P-256', x: field(-2), y: field(-3) };
  }
  if (kty === 3 && alg === -257) {
    return { kty: 'RSA', n: field(-1), e: field(-2) };
  }
  if (kty === 1 && alg === -8 && cose.get(-1) === 6) {
    return { kty: 'OKP', crv: 'Ed25519', x: field(-2) };
  }
  throw invalid('Passkey algorithm is not supported');
}

function importKey(jwk) {
  try {
    return createPublicKey({ key: jwk, format: 'jwk' });
  } catch (cause) {
    throw createError('AUTH_INVALID_PASSKEY', 'Passkey public key is malformed', { status: 400, cause });
  }
}

/**
 * Passkey (WebAuthn Level 2) registration and sign-in. `start*()` returns JSON
 * for `PublicKeyCredential.parseCreationOptionsFromJSON()` and
 * `parseRequestOptionsFromJSON()`; `finish*()` takes the credential's
 * `toJSON()`.
 *
 * Challenges are random, stored hashed, expire, and are deleted when read, so
 * a response cannot be replayed. Keep the challenge in the browser session too
 * and pass the server-session-bound value back as `expectedChallenge` on
 * `finish*()`, so nobody can substitute or replay it in another browser.
 * The browser must not be allowed to choose this value freely. Origin and relying-party id are checked on
 * every response, which is what makes passkeys phishing-resistant: list only
 * origins you control. A signature counter that goes backwards is refused as a
 * cloned authenticator. Attestation is requested as `none` and not verified:
 * the service proves possession of a key, not the make of the authenticator.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, rpId: string, rpName: string, origins: string[], userVerification?: 'required'|'preferred', challengeTtlSeconds?: number, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 *   With `userVerification: 'required'` (default) every sign-in counts as MFA.
 */
export function createPasskeyService({ store, rpId, rpName, origins, userVerification = 'required', challengeTtlSeconds = 300, audit, now = () => Date.now() }) {
  assertRecordStore(store);
  if (!rpId || !rpName || !Array.isArray(origins) || origins.length === 0 || !['required', 'preferred'].includes(userVerification)) {
    throw createError('AUTH_INVALID_PASSKEY_CONFIG', 'Passkeys need rpId, rpName, origins and a userVerification of required or preferred', { status: 500 });
  }
  for (const origin of origins) {
    const url = URL.canParse(origin) ? new URL(origin) : undefined;
    if (url?.origin !== origin || (url.hostname !== rpId && !url.hostname.endsWith(`.${rpId}`))) {
      throw createError('AUTH_INVALID_PASSKEY_CONFIG', `Passkey origin ${origin} must be an exact origin on ${rpId}`, { status: 500 });
    }
  }
  const auditor = createAuditor(audit);
  const rpIdHash = sha256(rpId);
  const credentialKey = (id) => `passkey:${hashKey(id)}`;
  const subjectGroup = (subject) => `passkey:${hashKey(subject)}`;
  const challengeKey = (challenge) => `passkey-challenge:${hashKey(challenge)}`;

  async function issueChallenge(value) {
    const challenge = randomBytes(32).toString('base64url');
    await store.insert(challengeKey(challenge), value, { expiresAt: now() + challengeTtlSeconds * 1000 });
    return challenge;
  }

  /** Checks clientDataJSON and uses up the challenge it answers. */
  async function openClientData(encoded, type, expectedChallenge) {
    const raw = decodeField(encoded, 'clientDataJSON');
    let clientData;
    try {
      clientData = JSON.parse(raw.toString('utf8'));
    } catch {
      throw invalid('Passkey clientDataJSON is malformed');
    }
    if (clientData?.type !== type) {
      throw invalid('Passkey response is for a different operation');
    }
    if (!origins.includes(clientData.origin) || clientData.crossOrigin === true) {
      throw invalid('Passkey response comes from an unexpected origin');
    }
    if (expectedChallenge !== undefined) {
      if (typeof expectedChallenge !== 'string' || !/^[A-Za-z0-9_-]+$/.test(expectedChallenge)) {
        throw invalid('Passkey browser challenge is missing or malformed');
      }
      if (typeof clientData.challenge !== 'string') {
        throw invalid('Passkey browser challenge is missing or malformed');
      }
      const actual = Buffer.from(clientData.challenge, 'base64url');
      const expected = Buffer.from(expectedChallenge, 'base64url');
      if (actual.length === 0 || !sameBytes(actual, expected)) {
        throw invalid('Passkey browser challenge does not match');
      }
    }
    const record = typeof clientData.challenge === 'string' && clientData.challenge.length > 0
      ? await store.take(challengeKey(clientData.challenge))
      : undefined;
    if (record?.value.type !== type) {
      throw invalid('Passkey challenge is unknown, expired or already used');
    }
    return { challenge: record.value, clientDataHash: sha256(raw) };
  }

  function parseAuthenticatorData(data) {
    if (data.length < 37 || !sameBytes(data.subarray(0, 32), rpIdHash)) {
      throw invalid('Passkey response is for a different relying party');
    }
    const flags = data[32];
    const has = (flag) => (flags & flag) !== 0;
    if (!has(FLAG.USER_PRESENT) || (userVerification === 'required' && !has(FLAG.USER_VERIFIED))) {
      throw invalid('The authenticator did not verify the user');
    }
    if (has(FLAG.BACKED_UP) && !has(FLAG.BACKUP_ELIGIBLE)) {
      throw invalid('Passkey backup flags are inconsistent');
    }
    return { attested: has(FLAG.ATTESTED), userVerified: has(FLAG.USER_VERIFIED), backupEligible: has(FLAG.BACKUP_ELIGIBLE), backedUp: has(FLAG.BACKED_UP), signCount: data.readUInt32BE(33) };
  }

  /** @returns {Promise<Passkey[]>} */
  async function credentialsOf(subject) {
    const credentials = [];
    for await (const record of iterateRecords(store, { group: subjectGroup(subject) })) {
      credentials.push(record.value);
    }
    return credentials;
  }

  const descriptor = ({ id, transports }) => ({ type: 'public-key', id, transports });

  /** Random and stable per subject; authenticators may expose it, so it is not the subject id. */
  async function userHandleFor(subject) {
    const key = `passkey-user:${hashKey(subject)}`;
    await store.insert(key, randomBytes(32).toString('base64url'));
    return (await store.get(key))?.value;
  }

  return {
    /**
     * @param {{subject: string, userName: string, displayName?: string}} input
     * @returns {Promise<Record<string, any>>} PublicKeyCredentialCreationOptionsJSON
     */
    async startRegistration({ subject, userName, displayName = userName }) {
      const [credentials, userHandle] = [await credentialsOf(subject), await userHandleFor(subject)];
      return {
        rp: { id: rpId, name: rpName },
        user: { id: userHandle, name: userName, displayName },
        challenge: await issueChallenge({ type: 'webauthn.create', subject }),
        pubKeyCredParams: [-8, -7, -257].map((alg) => ({ type: 'public-key', alg })),
        timeout: challengeTtlSeconds * 1000,
        excludeCredentials: credentials.map(descriptor),
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification },
        attestation: 'none'
      };
    },

    /**
     * @param {{subject: string, credential: PublicKeyCredentialJson|any, name?: string, expectedChallenge?: string}} input `subject` is the signed-in user.
     * @returns {Promise<PasskeySummary>}
     */
    async finishRegistration({ subject, credential, name, expectedChallenge }) {
      return auditor.run({ action: 'auth.passkey.register', actor: subject, target: subject }, async () => {
        const { challenge } = await openClientData(credential?.response?.clientDataJSON, 'webauthn.create', expectedChallenge);
        if (challenge.subject !== subject) {
          throw invalid('Passkey challenge belongs to another user');
        }
        const attestation = decodeCbor(decodeField(credential.response.attestationObject, 'attestationObject')).value;
        const data = attestation instanceof Map ? attestation.get('authData') : undefined;
        if (!Buffer.isBuffer(data)) {
          throw invalid('Passkey attestation is malformed');
        }
        const flags = parseAuthenticatorData(data);
        const idLength = data.length >= 55 ? data.readUInt16BE(53) : 0;
        if (!flags.attested || idLength === 0 || idLength > 1_023 || data.length <= 55 + idLength) {
          throw invalid('Passkey attestation is malformed');
        }
        const id = data.subarray(55, 55 + idLength).toString('base64url');
        if (credential.id !== id) {
          throw invalid('Passkey credential id does not match');
        }
        const publicKey = coseToJwk(decodeCbor(data, 55 + idLength).value);
        importKey(publicKey);
        const transports = Array.isArray(credential.response.transports) ? credential.response.transports : [];
        /** @type {Passkey} */
        const passkey = {
          id,
          subject,
          name: typeof name === 'string' ? name.slice(0, 100) : undefined,
          publicKey,
          signCount: flags.signCount,
          transports: transports.filter((transport) => typeof transport === 'string' && transport.length <= 32).slice(0, 8),
          backupEligible: flags.backupEligible,
          backedUp: flags.backedUp,
          createdAt: new Date(now()).toISOString()
        };
        if (!(await store.insert(credentialKey(id), passkey, { group: subjectGroup(subject), order: now() }))) {
          throw createError('AUTH_PASSKEY_EXISTS', 'This passkey is already registered', { status: 409 });
        }
        return summarize(passkey);
      });
    },

    /**
     * Omit `subject` for the usual username-less flow, where the user picks a
     * passkey. With `subject`, the options list that user's credential ids, so
     * only pass it for a user who already completed another factor.
     * @param {{subject?: string}} [input]
     * @returns {Promise<Record<string, any>>} PublicKeyCredentialRequestOptionsJSON
     */
    async startAuthentication({ subject } = {}) {
      return {
        rpId,
        challenge: await issueChallenge({ type: 'webauthn.get', subject }),
        timeout: challengeTtlSeconds * 1000,
        userVerification,
        allowCredentials: subject === undefined ? [] : (await credentialsOf(subject)).map(descriptor)
      };
    },

    /**
     * @param {{credential: PublicKeyCredentialJson|any, expectedChallenge?: string}} input
     * @returns {Promise<{subject: string, passkey: PasskeySummary, userVerified: boolean, methods: string[], mfa: boolean}>}
     *   Pass `methods` and `mfa` to `createAuthenticationClaims()`.
     */
    async finishAuthentication({ credential, expectedChallenge }) {
      return auditor.run({ action: 'auth.passkey.authenticate' }, async () => {
        const { challenge, clientDataHash } = await openClientData(credential?.response?.clientDataJSON, 'webauthn.get', expectedChallenge);
        decodeField(credential.id, 'id');
        const data = decodeField(credential.response.authenticatorData, 'authenticatorData');
        const signature = decodeField(credential.response.signature, 'signature');
        const flags = parseAuthenticatorData(data);
        const passkey = /** @type {Passkey|undefined} */ ((await store.get(credentialKey(credential.id)))?.value);
        const rejected = () => invalid('Passkey was not accepted', 401);
        if (!passkey || (challenge.subject !== undefined && challenge.subject !== passkey.subject)) {
          throw rejected();
        }
        const { userHandle } = credential.response;
        if (userHandle ? userHandle !== await userHandleFor(passkey.subject) : challenge.subject === undefined) {
          throw rejected();
        }
        const digest = passkey.publicKey.kty === 'OKP' ? null : 'sha256';
        if (!verify(digest, Buffer.concat([data, clientDataHash]), importKey(passkey.publicKey), signature)) {
          throw rejected();
        }

        const updated = await updateRecord(store, credentialKey(passkey.id), (record) => {
          if (!record) {
            throw rejected();
          }
          const { signCount } = record.value;
          // Synced passkeys always report 0; anything else must increase.
          if ((signCount > 0 || flags.signCount > 0) && flags.signCount <= signCount) {
            throw createError('AUTH_PASSKEY_CLONED', 'The passkey counter went backwards; it may have been copied', { status: 401 });
          }
          return {
            value: { ...record.value, signCount: flags.signCount, backedUp: flags.backedUp, lastUsedAt: new Date(now()).toISOString() },
            group: record.group,
            order: record.order
          };
        });
        return {
          subject: passkey.subject,
          passkey: summarize(updated),
          userVerified: flags.userVerified,
          methods: [flags.backupEligible ? 'swk' : 'hwk'],
          mfa: flags.userVerified
        };
      }, { describe: ({ subject }) => ({ actor: subject, target: subject }) });
    },

    /** @param {{subject: string}} input @returns {Promise<PasskeySummary[]>} */
    async list({ subject }) {
      return (await credentialsOf(subject)).map(summarize);
    },

    /** Removes one of the subject's own passkeys. @param {{subject: string, id: string}} input @returns {Promise<boolean>} */
    async remove({ subject, id }) {
      const record = await store.get(credentialKey(id));
      const removed = record?.value.subject === subject && await store.delete(credentialKey(id));
      auditor.record({ action: 'auth.passkey.remove', actor: subject, target: subject, details: { removed } });
      return removed;
    }
  };
}

/** @param {Passkey} passkey @returns {PasskeySummary} */
function summarize({ id, name, transports, backedUp, createdAt, lastUsedAt }) {
  return { id, name, transports, backedUp, createdAt, lastUsedAt };
}
