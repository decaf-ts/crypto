### Description

`@decaf-ts/crypto` provides browser-resilient wrappers around the Web Crypto / Node `crypto` APIs and optional integration with the `@decaf-ts` persistence framework.

#### Entry points

| Subpath | Contents |
|---------|----------|
| `@decaf-ts/crypto/common` | Shared algorithm types, `CryptoKey`, `getCrypto()`, `getSubtle()` |
| `@decaf-ts/crypto/node` | Node implementations: `Subtle`, `Crypto`, `Obfuscation`, PBKDF2 helpers |
| `@decaf-ts/crypto/browser` | Browser implementations: `Subtle`, `Crypto` |
| `@decaf-ts/crypto/jwt` | `sign`, `verify`, `verifyJwt`, `decodeJwtPayload`, `getTokenPayload`, `getUser`, `JwtOptions` |
| `@decaf-ts/crypto/integration` | `@encrypt` decorator, `SecretFunction`, `CryptoMeta`, crypto errors and constants |
| `@decaf-ts/crypto/integration/services/crypto` | `CryptoService` (AES-GCM encryption, PBKDF2 key derivation/hashing) |
| `@decaf-ts/crypto/integration/services/jwt` | `JwtService` (config from explicit options and `JWT__*` env vars) |

#### Key features

- `@encrypt(secret, algorithm)` on model properties encrypts before create/update and decrypts after read through `@decaf-ts/db-decorators` hooks (`onCreate`, `onUpdate`, `afterRead`).
- `CryptoService` derives keys from secrets with PBKDF2-HMAC-SHA256 and encrypts payloads with AES-GCM, returning base64 `encryptedData`, `iv`, and `salt`.
- JWT helpers use `jose` with HS256 (`sign`/`verify`) and support remote JWKS verification through `JwtOptions.verifyUrl` plus explicit `allowDecodeOnly` decoding.
- The `decaf-crypto` CLI exposes `encrypt`, `decrypt`, `obfuscate`, and `deobfuscate` commands.

> Known packaging gap (recorded for CTO): `package.json` currently has no `"."` export and no `"./overrides"` export. Import the documented subpaths above; the `ModelBuilder.encrypt` extension is only importable via source path in this repository until `./overrides` is added to `exports`.
