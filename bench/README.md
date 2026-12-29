# Crypto benchmarks (`crypto`)

Opt-in WebCrypto/Node benchmark harness for `@decaf-ts/crypto` (SAA-5425 /
plan P2-7b). Scripts, fixtures, and documentation only — no runtime or
default test-run changes.

## Commands

Run from this package root after building (`npm run build`):

```sh
npm run bench:crypto          # measure, self-check and print (no writes)
npm run bench:crypto:check    # ratio-based regression check against the fixture
npm run bench:crypto:update   # measure and overwrite the baseline fixture
```

The runner is `bench/run-crypto-bench.mjs` (Node ESM, `--expose-gc`). It loads
the built CJS artifacts (`lib/cjs`) directly and requires Node >= 20 for
`globalThis.crypto.subtle`. It is optional and is not part of `test`,
`test:all`, or CI.

## Files

- `bench/run-crypto-bench.mjs` — benchmark harness: WebCrypto and Node
  workloads, cross-backend parity checks, wrapper round-trips, baseline
  snapshot/check logic.
- `tests/fixtures/bench/crypto-bench-baseline.json` — committed baseline
  snapshot (`crypto-bench@1`, issue SAA-5425).

## What is measured

| Backend | Workloads |
| --- | --- |
| WebCrypto (`globalThis.crypto.subtle`) | `webcrypto.aesGcm.encrypt`, `webcrypto.aesGcm.decrypt`, `webcrypto.sha256.digest`, `webcrypto.hmac.sign` |
| Node (`node:crypto`) | `node.aesGcm.encrypt`, `node.aesGcm.decrypt`, `node.sha256.hash`, `node.hmac.create`, `decaf.obfuscation.obfuscate`, `decaf.obfuscation.deobfuscate` |
| Decaf wrappers | `decaf.subtle.aesGcm.encrypt`, `decaf.subtle.hmac.verify`, `decaf.cryptoService.encryptPayload`, `decaf.cryptoService.decryptPayload` |

The 11 `selfChecks` cross-validate WebCrypto/Node ciphertext interoperability
(each backend decrypts the other's AES-GCM output), digest/HMAC byte parity,
the decaf `getSubtle()` surface, `CryptoService` payload round-trips and
`Obfuscation` round-trips. Any failed check or workload checksum aborts the run.

## Thresholds and budgets

- `latencyRegressionRatio: 2.5` — per-workload median per-operation time
  (`p50Ms`) may not exceed 2.5x the snapshot baseline in `--check` mode.
- Values are batched (`samples` × `batch`) and measured with
  `process.hrtime.bigint()` after warmup; a single GC pass runs after warmup
  when `--expose-gc` is supplied.
- Baselines are machine-dependent: `--check` is intended for the same
  machine/runner as the snapshot, and is opt-in (never a default CI gate).
