![Banner](./workdocs/assets/decaf-logo.svg)
# @decaf-ts/crypto

## Secure Cryptographic Utilities for decaf-ts

The `@decaf-ts/crypto` module offers a comprehensive suite of cryptographic utilities designed to integrate seamlessly within the decaf-ts ecosystem. Providing a unified `SubtleCrypto` interface for both browser and Node.js environments, this library simplifies secure data handling. It features a powerful `@encrypt` decorator for automatic encryption and decryption of model properties during database operations, alongside robust tools for JSON Web Token (JWT) signing and verification. Whether you're securing sensitive model data or managing authentication tokens, `@decaf-ts/crypto` delivers essential cryptographic functionalities with ease of use and environmental adaptability.

![Licence](https://img.shields.io/github/license/decaf-ts/crypto.svg?style=plastic)
![GitHub language count](https://img.shields.io/github/languages/count/decaf-ts/crypto?style=plastic)
![GitHub top language](https://img.shields.io/github/languages/top/decaf-ts/crypto?style=plastic)

[![Build & Test](https://github.com/decaf-ts/crypto/actions/workflows/jest-coverage.yaml/badge.svg?event=pull_request)](https://github.com/decaf-ts/crypto/actions/workflows/jest-coverage.yaml)
[![CodeQL](https://github.com/decaf-ts/crypto/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/decaf-ts/crypto/actions/workflows/codeql-analysis.yml)[![Snyk Analysis](https://github.com/decaf-ts/crypto/actions/workflows/snyk-analysis.yaml/badge.svg)](https://github.com/decaf-ts/crypto/actions/workflows/snyk-analysis.yaml)
[![Release](https://github.com/decaf-ts/crypto/actions/workflows/release-on-merge-pr.yml/badge.svg?event=pull_request)](https://github.com/decaf-ts/crypto/actions/workflows/release-on-merge-pr.yml)

![Open Issues](https://img.shields.io/github/issues/decaf-ts/crypto.svg)
![Closed Issues](https://img.shields.io/github/issues-closed/decaf-ts/crypto.svg)
![Pull Requests](https://img.shields.io/github/issues-pr-closed/decaf-ts/crypto.svg)
![Maintained](https://img.shields.io/badge/Maintained%3F-yes-green.svg)

![Forks](https://img.shields.io/github/forks/decaf-ts/crypto.svg)
![Stars](https://img.shields.io/github/stars/decaf-ts/crypto.svg)
![Watchers](https://img.shields.io/github/watchers/decaf-ts/crypto.svg)

![Node Version](https://img.shields.io/badge/dynamic/json.svg?url=https%3A%2F%2Fraw.githubusercontent.com%2Fdecaf-ts%2Fcrypto%2Fmaster%2Fpackage.json&label=Node&query=$.engines.node&colorB=blue)
![NPM Version](https://img.shields.io/badge/dynamic/json.svg?url=https%3A%2F%2Fraw.githubusercontent.com%2Fdecaf-ts%2Fcrypto%2Fmaster%2Fpackage.json&label=NPM&query=$.engines.npm&colorB=purple)

Documentation [here](https://decaf-ts.github.io/crypto/), Test results [here](https://decaf-ts.github.io/crypto/workdocs/reports/html/test-report.html) and Coverage [here](https://decaf-ts.github.io/crypto/workdocs/reports/coverage/lcov-report/index.html)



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


# How to Use @decaf-ts/crypto

This document provides practical examples for using the `@decaf-ts/crypto` library.

## Runtime statics

Importing `@decaf-ts/crypto` restores the static override contract eagerly: it
loads `./overrides`, which registers the `ModelBuilder.prototype.encrypt`
helper in the shared `Metadata` `DecoratorCategories.MODEL_BUILDER` category so
`@decaf-ts/decorator-validation` discovers it automatically. No separate setup
step is required; `@encrypt` works without any additional setup. The package
does not register itself in `Metadata.libraries()`; register it explicitly with
`Metadata.registerLibrary` if needed.

```typescript
import "@decaf-ts/crypto";
import { ModelBuilder } from "@decaf-ts/decorator-validation";

const builder = ModelBuilder.builder();
builder.setName("DocumentBuilder");
builder.string("ssn");
builder.encrypt("ssn", "0123456789abcdef0123456789abcdef", {
  name: "AES-GCM",
  length: 256,
});
const Document = builder.build();
```

The root entrypoint (`@decaf-ts/crypto`) re-exports the `overrides` source
module in addition to `common` and `version`; it is not a package subpath. The
environment-specific APIs remain available under the `/node`, `/browser`, `/jwt`,
`/integration`, `/integration/services/*`, and optional `/cli` subpaths.

## 1. Using the `@encrypt` Decorator for Model Encryption

The `@encrypt` decorator encrypts property values before create/update and decrypts them after read through `@decaf-ts/db-decorators` hooks. The encrypted value (12-byte IV followed by ciphertext) is stored as one hexadecimal string.

> **Secret length matters.** The decorator imports the secret as a raw Web Crypto key for AES-GCM, so the UTF-8 byte length of a plain string secret must match the configured key length (`32` bytes for `length: 256`, `24` for `192`, `16` for `128`). Use a `SecretFunction` if the secret is resolved per model/context.

### TypeScript Example

```typescript
import { model, Model, required } from "@decaf-ts/decorator-validation";
import { prop } from "@decaf-ts/decoration";
import { encrypt } from "@decaf-ts/crypto/integration";

// AES-GCM 256 requires a 32-byte raw key
const SECRET = "integration-test-secret-32bytes!";
const AES_GCM_ALGORITHM = { name: "AES-GCM", length: 256 } as const;

@model()
class User extends Model {
  @prop()
  @required()
  id!: string;

  @prop()
  name?: string;

  @prop()
  @encrypt(SECRET, AES_GCM_ALGORITHM)
  ssn?: string; // stored as a hex string (IV + ciphertext)

  constructor(data?: Partial<User>) {
    super(data);
  }
}

async function demonstrateEncryption() {
  // Imagine you have a Repository<User> (for example with @decaf-ts/core + RamAdapter)
  // const userRepo = Repository.forModel(User);
  const newUser = new User({ id: "user123", name: "John Doe", ssn: "123-45-678" });

  // await userRepo.create(newUser);
  // In storage newUser.ssn is now a hex string (IV + ciphertext).

  // const fetchedUser = await userRepo.read("user123");
  // fetchedUser.ssn === "123-45-678"
  console.log(newUser.id);
}

demonstrateEncryption().catch(console.error);
```

#### Sequence Diagram: Encryption/Decryption Flow with `@encrypt`

```mermaid
sequenceDiagram
  participant App as Application
  participant UserM as User Model
  participant Decorator as @encrypt Decorator
  participant Repo as User Repository
  participant Subtle as SubtleCrypto API
  participant DB as Database

  App->>UserM: newUser.ssn = "sensitive data"
  App->>Repo: repo.create(updatedUser)
  Repo->>Decorator: onCreate(data[, key, model])
  Decorator->>Decorator: getCryptoSecret(secret | SecretFunction)
  Decorator->>Subtle: importKey("raw", secret, algorithm, ["encrypt","decrypt"])
  Decorator->>Subtle: encrypt({name, iv: random12Bytes}, key, data)
  Subtle-->>Decorator: encryptedData
  Decorator->>Decorator: hex(IV + encryptedData) -> model.ssn
  Repo->>DB: save({ssn: hexString})
  DB-->>Repo: Acknowledged
  App->>Repo: repo.read(id)
  Repo->>DB: fetch(id)
  DB-->>Repo: {ssn: hexString}
  Repo->>Decorator: afterRead(data, key, model)
  Decorator->>Decorator: hex -> IV (first 12 bytes) + ciphertext
  Decorator->>Subtle: decrypt({name, iv}, key, ciphertext)
  Subtle-->>Decorator: plaintext JSON
  Decorator->>UserM: model.ssn = parsed value
  Repo-->>App: fetchedUser
```

## 2. Basic `SubtleCrypto` Encryption and Decryption

Use `getSubtle()` / `getCrypto()` from `@decaf-ts/crypto/common` for environment-specific implementations (Node or browser).

```typescript
import { getSubtle, type CryptoKey } from "@decaf-ts/crypto/common";

async function basicSubtleCryptoExample() {
  const subtle = await getSubtle();

  // 1. Generate raw key material and import an AES-GCM key
  const algorithm = { name: "AES-GCM", length: 256 };
  const keyMaterial = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const aesKey: CryptoKey = await subtle.importKey(
    "raw",
    keyMaterial,
    algorithm,
    true,
    ["encrypt", "decrypt"]
  );

  // 2. Prepare data and a 96-bit IV (recommended for AES-GCM)
  const originalData = "Hello, secure world!";
  const encodedData = new TextEncoder().encode(originalData);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));

  // 3. Encrypt
  const encryptedData = await subtle.encrypt(
    { name: algorithm.name, iv },
    aesKey,
    encodedData
  );

  // 4. Decrypt
  const decryptedData = await subtle.decrypt(
    { name: algorithm.name, iv },
    aesKey,
    encryptedData
  );

  const decodedData = new TextDecoder().decode(decryptedData);
  console.log("Decrypted Data:", decodedData);
  console.assert(decodedData === originalData, "Decryption failed!");
}

basicSubtleCryptoExample().catch(console.error);
```

## 3. Using `CryptoService`

`CryptoService` exposes secret-based AES-GCM encryption and PBKDF2 password hashing.

```typescript
import { CryptoService } from "@decaf-ts/crypto/integration/services/crypto";

async function cryptoServiceExample() {
  const service = new CryptoService();
  await service.boot({ aesGcm: { length: 256 }, ivLength: 12 });

  const result = await service.encrypt("hello", "secret");
  // result = { encryptedData (base64 IV+ciphertext), iv (base64), salt (base64) }

  const plain = await service.decrypt(result.encryptedData, "secret", result.salt);
  console.log(plain); // "hello"

  // PBKDF2 hashing (defaults: 150_000 iterations, sha256; warns below 100_000)
  const hash = await service.pbkdf2Hash("password", 150_000);
  console.log(service.verifyPbkdf2("password", hash)); // true

  // Key derivation helpers
  const derived = await service.deriveKeyFromSecret("secret");
  const { salt, key } = service.extractKeyFromDerivedKey(derived);
  console.log({ salt, key });
}

cryptoServiceExample().catch(console.error);
```

## 4. JWT Signing and Verification

```typescript
import { sign, verify } from "@decaf-ts/crypto/jwt";

async function jwtExample() {
  const secret = "your-very-strong-jwt-secret-at-least-32-chars";
  const jwtOptions = { secret, expiry: "1h" };

  const token = await sign(
    { userId: "user123", role: "admin", data: { organization: "decaf-ts" } },
    jwtOptions
  );

  const decodedPayload = await verify<{ userId: string; role: string }>(
    token,
    jwtOptions
  );
  console.log("Verified Payload:", decodedPayload);

  try {
    await verify(token + "x", jwtOptions);
    console.error("Verification should have failed for a tampered token");
  } catch (error) {
    console.log("Tampered token verification failed as expected.");
  }
}

jwtExample().catch(console.error);
```

`verify` is an alias for `verifyJwt`. Verification options:

- `secret`: verify with HS256 (the signing algorithm used by `sign`).
- `verifyUrl`: verify against a remote JWKS endpoint (asymmetric keys).
- `clockToleranceSeconds`: clock-skew tolerance for time-based claims.
- `allowDecodeOnly: true`: explicit code-level opt-in to decode without verifying; throws `InternalError` when no option is configured.

`JwtService` (`@decaf-ts/crypto/integration/services/jwt`) adds config loading from `JWT__SECRET`, `JWT__EXPIRY`, `JWT__VERIFY_URL`, and `JWT__CLOCK_TOLERANCE_SECONDS`, plus header parsing (`fromHeader`) and `decodeJwt`/`createJwt` helpers.

## 5. CLI (`decaf-crypto`)

The CLI program is exposed through the optional `@decaf-ts/crypto/cli` subpath (default export
`createCliProgram()`), and is wired to the `decaf-crypto` bin (`lib/cjs/bin/cli.cjs`). The root
entrypoint does not include the CLI (its runtime API remains 6 exports). `src/cli-module.ts`
(default re-export of `./cli`) and `src/cli-utils.ts` (re-export of `./cli/files`) remain
compatibility source paths only, not package subpaths.

```typescript
import createCliProgram from "@decaf-ts/crypto/cli";

const program = createCliProgram();
program.parse(process.argv);
```

```bash
# Encrypt data (prints JSON with encryptedData, iv, salt)
decaf-crypto encrypt --data "hello world" --secret "my-secret" --key-length 256 --iv-length 12

# Encrypt a file in place (writes JSON over the input file) or to --out
decaf-crypto encrypt --file ./input.txt --secret "my-secret" --out ./input.txt.enc

# Decrypt JSON data or a JSON encrypted file
decaf-crypto decrypt --file ./input.txt.enc --secret "my-secret" --out ./input.txt

# Obfuscate a file or directory (adds .enc), optionally deleting originals
decaf-crypto obfuscate --target ./assets/logo.png --secret "my-secret"
decaf-crypto obfuscate --targets ./assets,./public --secret "my-secret"
decaf-crypto deobfuscate --target ./assets/logo.png.enc --secret "my-secret"
```

- `--secret` is required for all four commands.
- `encrypt`/`decrypt` accept exactly one of `--data` or `--file`; `--key-length` is `128|192|256` and `--iv-length` defaults to `12`.
- For `encrypt --file` and `decrypt --file`, omitting `--out` overwrites the input file.
- `obfuscate`/`deobfuscate` use `--target`/`--targets`/`--root` (not `--file`/`--dir`) plus `--remove-original`, `--remove-original-in <dirs>`, and `--keep-original` (`--keep-original` wins).

## 6. Benchmarks

An opt-in benchmark harness measures WebCrypto, Node and decaf wrapper workloads and
cross-validates their output. It runs from the package root after `npm run build` and is never
part of `test`, `test:all`, or CI:

```sh
npm run bench:crypto          # measure, self-check and print (no writes)
npm run bench:crypto:check    # ratio-based regression check against the baseline fixture
npm run bench:crypto:update   # measure and overwrite tests/fixtures/bench/crypto-bench-baseline.json
```

See `bench/README.md` for the measured workloads, the 11 self-checks, and the
`latencyRegressionRatio: 2.5` threshold.

## FAQ / Known Issues

- **`@encrypt` fails with a key-length error.** The plain string secret must be the exact raw key size for the algorithm (`32` UTF-8 bytes for AES-256, `24` for AES-192, `16` for AES-128). Pass a 32-byte string for `{ name: "AES-GCM", length: 256 }` or use a `SecretFunction`.
- **`@prop` import.** `prop` is exported by `@decaf-ts/decoration`, not `@decaf-ts/decorator-validation`. `model`, `Model`, and validation decorators come from `@decaf-ts/decorator-validation`.
- **Which encrypted format is stored?** Hex-encoded `IV || ciphertext` with a fixed 12-byte IV (first 24 hex chars are the IV). The decorator encrypts `JSON.stringify(value)` and parses it back on read.
- **`ModelBuilder.encrypt(...)`.** Importing `@decaf-ts/crypto` registers the helper in the shared `Metadata` `DecoratorCategories.MODEL_BUILDER` category with no separate setup step; `@decaf-ts/decorator-validation` discovers it automatically. The root entrypoint re-exports the overrides module, so `import "@decaf-ts/crypto"` is sufficient.
- **Root export.** `@decaf-ts/crypto` (`.`) is the root entrypoint and re-exports `common`, `version`, and `overrides` (6 runtime exports); environment-specific APIs remain under `/node`, `/browser`, `/jwt`, `/integration`, `/integration/services/*`, and the optional `/cli` subpath.
- **CLI import.** Import the CLI program from `@decaf-ts/crypto/cli` (`import createCliProgram from "@decaf-ts/crypto/cli"`); it is not exported from the root entrypoint. The `decaf-crypto` bin is the executable equivalent, and `src/cli-module.ts` / `src/cli-utils.ts` are compatibility source re-exports only.
- **`decaf-crypto encrypt --file` without `--out` overwrites the file.** It writes the JSON envelope (`encryptedData`, `iv`, `salt`) back to the same path. Use `--out` when you want a separate file.
- **Obfuscate/deobfuscate flags.** Use `--target <path>`, `--targets a,b`, or rely on automatic `assets` directory discovery under `--root` (`lib`, `dist`, `src`). `--file` / `--dir` are not options on this CLI.
- **Decrypt rejects payloads without `salt`.** The CLI requires `salt` in the JSON input (it is produced by `encrypt`); `--key-length` and `--iv-length` must match the encryption settings.


### Related

[![Readme Card](https://github-readme-stats.vercel.app/api/pin/?username=decaf-ts&repo=ts-workspace)](https://github.com/decaf-ts/ts-workspace)

### Social

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/TiagoVenceslau/)




#### Languages

![TypeScript](https://img.shields.io/badge/TypeScript-007ACC?style=for-the-badge&logo=typescript&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![NodeJS](https://img.shields.io/badge/Node.js-43853D?style=for-the-badge&logo=node.js&logoColor=white)
![ShellScript](https://img.shields.io/badge/Shell_Script-121011?style=for-the-badge&logo=gnu-bash&logoColor=white)

## Getting help

If you have bug reports, questions or suggestions, please [create a new issue](https://github.com/decaf-ts/ts-workspace/issues/new/choose).

## Contributing

I am grateful for any contributions made to this project. Please read [this](./workdocs/tutorials/Contributing.md) to get started.

## Supporting

The first and easiest way you can support it is by [Contributing](./workdocs/tutorials/Contributing.md). Even just finding a typo in the documentation is important.

Financial support is always welcome and helps keep both me and the project alive and healthy.

So if you can, if this project in any way. either by learning something or simply by helping you save precious time, please consider donating.

## License

This project is released under the [Mozilla Public License 2.0](./LICENSE.md).

By developers, for developers...