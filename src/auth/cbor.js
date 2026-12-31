import { createError } from '../shared/errors.js';

function malformed() {
  return createError('AUTH_INVALID_PASSKEY', 'Malformed CBOR data', { status: 400 });
}

/**
 * Internal: decodes the CTAP2 canonical CBOR subset WebAuthn uses (integers,
 * byte/text strings, arrays, maps, booleans, null). Everything else, including
 * indefinite lengths, tags and duplicate keys, is rejected.
 *
 * @param {Buffer} buffer
 * @param {number} [start]
 * @returns {{value: any, end: number}} `end` is the offset after the item.
 */
export function decodeCbor(buffer, start = 0) {
  let offset = start;

  function bytes(length) {
    if (length > buffer.length - offset) {
      throw malformed();
    }
    offset += length;
    return buffer.subarray(offset - length, offset);
  }

  function argument(info) {
    if (info < 24) {
      return info;
    }
    if (info === 24) {
      return bytes(1)[0];
    }
    if (info === 25) {
      return bytes(2).readUInt16BE();
    }
    if (info === 26) {
      return bytes(4).readUInt32BE();
    }
    throw malformed();
  }

  function item(depth) {
    if (depth > 8) {
      throw malformed();
    }
    const initial = bytes(1)[0];
    const major = initial >> 5;
    const info = initial & 0x1f;
    if (major === 7) {
      if (info === 20 || info === 21) {
        return info === 21;
      }
      if (info === 22) {
        return null;
      }
      throw malformed();
    }
    const length = argument(info);
    switch (major) {
      case 0: return length;
      case 1: return -1 - length;
      case 2: return Buffer.from(bytes(length));
      case 3: return bytes(length).toString('utf8');
      case 4: {
        const list = [];
        for (let index = 0; index < length; index += 1) {
          list.push(item(depth + 1));
        }
        return list;
      }
      case 5: {
        const map = new Map();
        for (let index = 0; index < length; index += 1) {
          const key = item(depth + 1);
          if (!['string', 'number'].includes(typeof key) || map.has(key)) {
            throw malformed();
          }
          map.set(key, item(depth + 1));
        }
        return map;
      }
      default: throw malformed();
    }
  }

  return { value: item(0), end: offset };
}
