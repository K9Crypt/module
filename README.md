![K9Crypt banner](https://www.upload.ee/image/18092921/k9crypt-npm-banner.png)

# K9Crypt

Node.js encryption module. Encrypts strings, Buffers, files, and batches with
AES-256-GCM or ChaCha20-Poly1305, a keyed integrity MAC, optional compression,
and optional time-scoped keys.

## Install

```bash
bun add k9crypt
```

## Quick start

```javascript
const K9crypt = require('k9crypt');

async function main() {
  const encryptor = new K9crypt('VeryLongSecretKey!@#1234567890');

  const encrypted = await encryptor.encrypt('Hello, World!');
  const decrypted = await encryptor.decrypt(encrypted);

  console.log(decrypted); // Hello, World!
}

main().catch((err) => console.error(err.message));
```

If no secret key is passed, the instance generates a random 50-byte key:

```javascript
const encryptor = new K9crypt();
const generatedKey = encryptor.getGenerated(); // Buffer copy, keep it safe
```

Buffer input is returned as a Buffer; string input is returned as a string.

## API

### `new K9crypt(secretKey?, options?)`

- `secretKey`: `string` or `Buffer`, non-empty. Use a long random secret.
- `options.compressionLevel`: `0`-`9`, default `0` (off). Higher means smaller
  payloads and more CPU.

### `encrypt(plaintext, options?) -> Promise<string>`

Options:

- `compressionLevel`: override the instance default.
- `timeStepSeconds` (or `stepSeconds`): `1`-`86400`, default `300`.
- `issuedAt` (or `issuedAtUnix`): Unix timestamp in seconds, default now.

### `decrypt(ciphertext, options?) -> Promise<string|Buffer>`

Options:

- `maxAgeSeconds`: reject payloads older than this.
- `allowedClockSkewSeconds`: clock skew allowance, default `0`.
- `nowUnixSeconds`: override current time (useful in tests).
- `allowLegacyPayloads`: set `false` to reject V3/V4 payloads.
- `allowInsecureLegacyPayloads`: set `true` to accept V1/V2 payloads.

### File and batch methods

```javascript
const fileCt = await encryptor.encryptFile('buffered data', {
  compressionLevel: 6,
  onProgress: ({ processedBytes }) => console.log(processedBytes)
});
const filePt = await encryptor.decryptFile(fileCt);

const manyCt = await encryptor.encryptMany(['a', 'b', 'c'], {
  parallel: true,
  batchSize: 2
});
const manyPt = await encryptor.decryptMany(manyCt, {
  parallel: true,
  batchSize: 2,
  skipInvalid: true
});
```

- `encryptFile` / `decryptFile`: bounded in-memory use, max `16 MiB` input.
- `encryptMany` / `decryptMany`: arrays of strings/Buffers; `null` items stay
  `null`. `skipInvalid` returns `null` for failed items instead of throwing.
- `destroy()`: wipes cached keys and blocks further use of the instance.

### Errors

Crypto and payload failures use generic messages such as `Encryption failed`,
`Decryption failed`, `File decryption failed`, and `Multiple decryption failed`.
They never reveal why a payload was rejected.

Invalid caller options throw `OptionError` (or a marked `RangeError`) with a
specific message. `OptionError` is exported as `K9crypt.OptionError`.

## Security model

New payloads use **V5**:

- Header: magic, version, flags, cipher, time step, issued time.
- Per-payload random salt and IV.
- Message key derived from the master key + salt + time bucket via HMAC-SHA512.
- Header passed as AEAD associated data.
- Keyed MAC-SHA512 over the authenticated body.
- Freshness checks run only **after** authentication.

Limits: 100 MiB plaintext, 200 MiB ciphertext/base64, 16 MiB files, 100 MiB
decompressed output. These ceilings prevent oversized inputs and decompression
bombs.

`maxAgeSeconds` is a freshness policy, not a standalone replay-protection
system.

## Legacy payloads

- **V3/V4** (keyed MAC): decrypt by default. Disable with
  `{ allowLegacyPayloads: false }`.
- **V1/V2** (unkeyed compile-time integrity): disabled unless you pass
  `{ allowInsecureLegacyPayloads: true }`. Anyone can recompute their digest,
  so enable only for migration.

```javascript
await encryptor.decrypt(v4Payload); // allowed
await encryptor.decrypt(v4Payload, { allowLegacyPayloads: false }); // rejected
await encryptor.decrypt(v1Payload); // rejected
await encryptor.decrypt(v1Payload, { allowInsecureLegacyPayloads: true }); // opt-in
```

## Agent quick reference

- Entry point: `const K9crypt = require('k9crypt')`.
- Methods: `encrypt`, `decrypt`, `encryptFile`, `decryptFile`, `encryptMany`,
  `decryptMany`, `getGenerated`, `destroy`.
- Defaults: compression `0`, time step `300`, cipher AES-256-GCM.
- Output: base64 string; original string/Buffer type is preserved.
- Limits: 100 MiB plaintext, 16 MiB file input, 100 MiB decompressed.
- Security invariants: authenticate before freshness check; generic error
  messages for payload failures; V1/V2 require explicit opt-in.
- Do not log or commit secret keys. Call `destroy()` when done.

## License

MIT
