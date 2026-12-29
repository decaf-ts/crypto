### Description

`@decaf-ts/crypto` provides browser-resilient wrappers around the Web Crypto / Node `crypto` APIs and optional integration with the `@decaf-ts` persistence framework.

#### Entry points

| Subpath | Contents |
|---------|----------|
| `@decaf-ts/crypto` | Root entrypoint; restores the static override contract on import and re-exports `common`, `version`, and `overrides` (the `encrypt` `ModelBuilder` helper registration and its type augmentation) |
| `@decaf-ts/crypto/common` | Shared algorithm types, `CryptoKey`, `getCrypto()`, `getSubtle()` |
| `@decaf-ts/crypto/node` | Node implementations: `Subtle`, `Crypto`, `Obfuscation`, PBKDF2 helpers |
| `@decaf-ts/crypto/browser` | Browser implementations: `Subtle`, `Crypto` |
| `@decaf-ts/crypto/jwt` | `sign`, `verify`, `verifyJwt`, `decodeJwtPayload`, `getTokenPayload`, `getUser`, `JwtOptions` |
| `@decaf-ts/crypto/integration` | `@encrypt` decorator, `SecretFunction`, `CryptoMeta`, crypto errors and constants |
| `@decaf-ts/crypto/integration/services/crypto` | `CryptoService` (AES-GCM encryption, PBKDF2 key derivation/hashing) |
| `@decaf-ts/crypto/integration/services/jwt` | `JwtService` (config from explicit options and `JWT__*` env vars) |
| `@decaf-ts/crypto/cli` | Optional CLI subpath: default export `createCliProgram()` plus `encrypt`/`decrypt`/`obfuscate`/`deobfuscate` command definitions and filesystem helpers |

#### Key features

- `@encrypt(secret, algorithm)` on model properties encrypts before create/update and decrypts after read through `@decaf-ts/db-decorators` hooks (`onCreate`, `onUpdate`, `afterRead`).
- `CryptoService` derives keys from secrets with PBKDF2-HMAC-SHA256 and encrypts payloads with AES-GCM, returning base64 `encryptedData`, `iv`, and `salt`.
- JWT helpers use `jose` with HS256 (`sign`/`verify`) and support remote JWKS verification through `JwtOptions.verifyUrl` plus explicit `allowDecodeOnly` decoding.
- The `decaf-crypto` bin and the optional `@decaf-ts/crypto/cli` subpath expose `encrypt`, `decrypt`, `obfuscate`, and `deobfuscate` commands.
- An opt-in benchmark harness (`bench/`, `bench:crypto*` scripts) measures WebCrypto/Node workloads and the decaf wrappers; it is not part of `test`, `test:all`, or CI.

#### Module structure

The restored root runtime API is unchanged (6 exports: `getCrypto`, `getSubtle`, `VERSION`, `COMMIT`, `FULL_VERSION`, and `PACKAGE_NAME`; the rejected SAA-5410 HEAD surface of 9 additionally exported `CRYPTO_EXTENSION`, `installCrypto`, and `uninstallCrypto`, all removed in the revert). The CLI and benchmark were reorganized behind an optional subpath:

- `src/cli/` — CLI implementation now exported as the optional `@decaf-ts/crypto/cli` subpath:
  - `index.ts` — default `createCliProgram()` factory registering the commands
  - `data-commands.ts` — `encrypt` and `decrypt` commands
  - `obfuscate-commands.ts` — `obfuscate` and `deobfuscate` commands
  - `files.ts` — filesystem helpers (`walk`, `findAssetDirs`, `shouldRemoveOriginalFile`, `processSingleFile`, `processTargets`)
  - `logger.ts` — CLI logger (`Logging.for("crypto-cli")`)
- `src/cli-module.ts` — one-line compatibility re-export of the default `./cli` program (it is a source module path, not a package subpath).
- `src/cli-utils.ts` — compatibility re-export of `./cli/files` (source module path only).
- `src/bin/cli.ts` — `decaf-crypto` bin entry point (`lib/cjs/bin/cli.cjs`) importing the CLI program.
- `bench/run-crypto-bench.mjs` — opt-in benchmark harness (Node ESM, `--expose-gc`, loads built `lib/cjs` artifacts).
- `bench/README.md` — benchmark commands, workloads, thresholds and baseline policy.
- `tests/fixtures/bench/crypto-bench-baseline.json` — committed baseline snapshot (`crypto-bench@1`).
- `package.json` adds the `./cli` export and the `bench:crypto`, `bench:crypto:check`, and `bench:crypto:update` scripts.

The package restores its static override contract on import: importing `@decaf-ts/crypto` loads `./overrides`, which registers the `encrypt` `ModelBuilder` helper in the shared `Metadata` `DecoratorCategories.MODEL_BUILDER` category so `@decaf-ts/decorator-validation` discovers it automatically. No separate setup step is required; `@encrypt` works without any additional setup. The package does not register itself in `Metadata.libraries()`; register it explicitly with `Metadata.registerLibrary` if needed. The `overrides` source module is re-exported from the root entrypoint; it is not a package subpath. The root, overrides index, and override module entries are declared as intentional side effects in `package.json#sideEffects`.
