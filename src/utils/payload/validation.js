const { PAYLOAD_CURRENT_VERSION } = require('../../constants');
const { optionError, optionRangeError } = require('../errors');

// Upper bound of the payload versions whose integrity tag is not keyed:
// V1/V2 authenticate with a compile-time HMAC key + Argon2id, i.e. anyone can
// recompute a "valid" digest without any secret. They are therefore opt-in.
const KEYLESS_INTEGRITY_MAX_VERSION = 2;

const normalizeSafeInteger = (value, fieldName) => {
  if (!Number.isSafeInteger(value)) throw optionError(`${fieldName} must be a safe integer`);
  if (value < 0) throw optionRangeError(`${fieldName} must be >= 0`);
  return value;
};

const normalizeUnixSeconds = (value, fieldName) => {
  const s = normalizeSafeInteger(value, fieldName);
  if (s > Number.MAX_SAFE_INTEGER) throw optionRangeError(`${fieldName} is too large`);
  return s;
};

// Freshness is a *policy* check, never an authenticity check. Callers must run it
// after the payload has been authenticated so that unauthenticated metadata can
// never influence the result of a decryption attempt.
exports.validateFreshness = (payload, options = {}) => {
  if (!payload.timeMetadata) return;
  if (options.maxAgeSeconds === undefined || options.maxAgeSeconds === null) return;

  const maxAge = normalizeSafeInteger(options.maxAgeSeconds, 'maxAgeSeconds');
  const skew = normalizeSafeInteger(options.allowedClockSkewSeconds ?? 0, 'allowedClockSkewSeconds');
  const now = BigInt(normalizeUnixSeconds(options.nowUnixSeconds ?? Math.floor(Date.now() / 1000), 'nowUnixSeconds'));
  const issuedAt = BigInt(payload.timeMetadata.issuedAt);

  if (now + BigInt(skew) < issuedAt) throw new Error('Payload was issued in the future');
  if (now > issuedAt + BigInt(maxAge) + BigInt(skew)) throw new Error('Payload expired');
};

exports.validateLegacyPolicy = (payload, options = {}) => {
  // V1/V2: no keyed authentication at all -> explicit opt-in only
  if (payload.version <= KEYLESS_INTEGRITY_MAX_VERSION) {
    if (options.allowInsecureLegacyPayloads !== true) {
      throw new Error('Unsupported payload format');
    }
    return;
  }

  if (options.allowLegacyPayloads !== false) return;
  if (payload.version < PAYLOAD_CURRENT_VERSION) throw new Error('Previous payload format is disabled');
};
