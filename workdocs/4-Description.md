### Description

`@decaf-ts/crypto` provides browser-resilient wrappers around the Web Crypto / Node `crypto` APIs and optional integration with the `@decaf-ts` persistence framework.

#### Entry points

| Subpath | Contents |
|---------|----------|
| `@decaf-ts/crypto` | Root entrypoint; re-exports `common`, `version`, `overrides` (type augmentation for `ModelBuilder.prototype.encrypt`), and `extensions` (`installCrypto`/`uninstallCrypto`/`CRYPTO_EXTENSION`) |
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

The package is side-effect free on import and does not self-register its library version. `@encrypt` works without installation; call `installCrypto()` (exported from the root entrypoint) to install the `ModelBuilder.prototype.encrypt` helper. `installCrypto()` does not register `@decaf-ts/crypto` in `Metadata.libraries()`; register it explicitly with `Metadata.registerLibrary` if needed. The `overrides` and `extensions` source modules are re-exported from the root entrypoint; they are not package subpaths. The cross-package migration notes live at `workdocs/migrations/SAA-5410-explicit-install-facades.md` in the workspace root.
