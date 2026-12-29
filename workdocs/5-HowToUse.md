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
