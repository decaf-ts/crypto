#!/usr/bin/env node
/* global process, Buffer */
/**
 * Opt-in WebCrypto / Node crypto benchmark runner (SAA-5425 / plan P2-7b).
 *
 * Compares the WebCrypto (`SubtleCrypto`) and Node (`node:crypto`) backends
 * used by `@decaf-ts/crypto`, plus the decaf wrappers over them:
 *   - direct WebCrypto AES-GCM, SHA-256 digest and HMAC
 *   - direct Node AES-GCM, SHA-256 hash and HMAC
 *   - decaf `getSubtle()` / `Obfuscation` / `CryptoService` wrappers
 * Also cross-checks ciphertext/digest/HMAC interoperability between the two
 * backends and round-trips through the decaf wrappers.
 *
 * Commands (from the `crypto` package root, after `npm run build`):
 *   node --expose-gc bench/run-crypto-bench.mjs --update
 *   node --expose-gc bench/run-crypto-bench.mjs --check
 *   node --expose-gc bench/run-crypto-bench.mjs
 */
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createCipheriv, createDecipheriv, createHash, createHmac } from "node:crypto";
import { cpus } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);

const scriptDir = dirname(fileURLToPath(import.meta.url));
const packageRoot = resolve(scriptDir, "..");
const baselinePath = join(
  packageRoot,
  "tests",
  "fixtures",
  "bench",
  "crypto-bench-baseline.json"
);
const args = new Set(process.argv.slice(2));
const updateBaseline = args.has("--update");
const checkBaseline = args.has("--check");

const packageJson = JSON.parse(
  readFileSync(join(packageRoot, "package.json"), "utf8")
);
const cryptoNode = require("../lib/cjs/node/index.cjs");
const common = require("../lib/cjs/common/index.cjs");
const integration = require("../lib/cjs/integration/services/CryptoService.cjs");
const { Obfuscation } = cryptoNode;
const { getSubtle } = common;
const { CryptoService } = integration;

const webCrypto = globalThis.crypto;
if (!webCrypto?.subtle) {
  console.error("crypto benchmark requires globalThis.crypto.subtle (Node >= 20)");
  process.exit(1);
}
const webSubtle = webCrypto.subtle;
const decafSubtle = await getSubtle();

const AES_KEY = new Uint8Array(32).map((_, index) => (index * 7 + 3) % 256);
const AES_IV = new Uint8Array(12).map((_, index) => 0x20 + index);
const AES_KEY_NODE = Buffer.from(AES_KEY);
const AES_IV_NODE = Buffer.from(AES_IV);
const PAYLOAD_BYTES = new Uint8Array(1024).map((_, index) => index % 251);
const PAYLOAD_TEXT = new TextDecoder().decode(PAYLOAD_BYTES);
const PAYLOAD_BUFFER = Buffer.from(PAYLOAD_BYTES);
const TAG_BYTES = 16;

const webAesKey = await webSubtle.importKey(
  "raw",
  AES_KEY,
  { name: "AES-GCM", length: 256 },
  false,
  ["encrypt", "decrypt"]
);
const decafAesKey = await decafSubtle.importKey(
  "raw",
  AES_KEY,
  { name: "AES-GCM", length: 256 },
  false,
  ["encrypt", "decrypt"]
);
const webHmacKey = await webSubtle.importKey(
  "raw",
  AES_KEY,
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign", "verify"]
);
const decafHmacKey = await decafSubtle.importKey(
  "raw",
  AES_KEY,
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign", "verify"]
);

const webCiphertext = new Uint8Array(
  await webSubtle.encrypt(
    { name: "AES-GCM", iv: AES_IV },
    webAesKey,
    PAYLOAD_BYTES
  )
);
const nodeCipher = createCipheriv("aes-256-gcm", AES_KEY_NODE, AES_IV_NODE);
const nodeCiphertext = Buffer.concat([
  nodeCipher.update(PAYLOAD_BUFFER),
  nodeCipher.final(),
  nodeCipher.getAuthTag(),
]);
const webDigest = new Uint8Array(
  await webSubtle.digest("SHA-256", PAYLOAD_BYTES)
);
const nodeDigest = createHash("sha256").update(PAYLOAD_BUFFER).digest();
const webHmac = new Uint8Array(
  await webSubtle.sign("HMAC", webHmacKey, PAYLOAD_BYTES)
);
const nodeHmac = createHmac("sha256", AES_KEY_NODE)
  .update(PAYLOAD_BUFFER)
  .digest();

const cryptoService = new CryptoService();
await cryptoService.boot({ aesGcm: { length: 256 }, ivLength: 12 });
const keyB64 = Buffer.from(AES_KEY).toString("base64");
const serviceEncrypted = await cryptoService.encryptPayload(
  PAYLOAD_TEXT,
  "bench-key",
  keyB64
);
const obfuscated = Obfuscation.obfuscate("bench-secret", PAYLOAD_BUFFER);

async function decryptWithNode(combined) {
  const buffer = Buffer.from(combined);
  const ciphertext = buffer.subarray(0, buffer.length - TAG_BYTES);
  const tag = buffer.subarray(buffer.length - TAG_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", AES_KEY_NODE, AES_IV_NODE);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

const selfChecks = {
  "aes.webDecrypt": new TextDecoder().decode(
    await webSubtle.decrypt(
      { name: "AES-GCM", iv: AES_IV },
      webAesKey,
      webCiphertext
    )
  ) === PAYLOAD_TEXT,
  "aes.webToNode": (await decryptWithNode(webCiphertext)).equals(PAYLOAD_BUFFER),
  "aes.nodeToWeb": new TextDecoder().decode(
    await webSubtle.decrypt(
      { name: "AES-GCM", iv: AES_IV },
      webAesKey,
      nodeCiphertext
    )
  ) === PAYLOAD_TEXT,
  "aes.nodeRoundTrip": (() => {
    const buffer = Buffer.from(nodeCiphertext);
    const decipher = createDecipheriv("aes-256-gcm", AES_KEY_NODE, AES_IV_NODE);
    decipher.setAuthTag(buffer.subarray(buffer.length - TAG_BYTES));
    return Buffer.concat([
      decipher.update(buffer.subarray(0, buffer.length - TAG_BYTES)),
      decipher.final(),
    ]).equals(PAYLOAD_BUFFER);
  })(),
  "digest.parity": Buffer.from(webDigest).equals(nodeDigest),
  "digest.decafParity": Buffer.from(
    new Uint8Array(await decafSubtle.digest("SHA-256", PAYLOAD_BYTES))
  ).equals(nodeDigest),
  "hmac.parity": Buffer.from(webHmac).equals(nodeHmac),
  "hmac.decafVerify": await decafSubtle.verify(
    "HMAC",
    decafHmacKey,
    nodeHmac,
    PAYLOAD_BYTES
  ),
  "decafSubtle.exposed":
    typeof decafSubtle.encrypt === "function" &&
    typeof decafSubtle.decrypt === "function",
  "cryptoService.roundTrip":
    (await cryptoService.decryptPayload(
      serviceEncrypted.encryptedData,
      keyB64
    )) === PAYLOAD_TEXT,
  "obfuscation.roundTrip": Obfuscation.deobfuscate(
    "bench-secret",
    obfuscated
  ).equals(PAYLOAD_BUFFER),
};

const failedChecks = Object.entries(selfChecks)
  .filter(([, ok]) => !ok)
  .map(([key]) => key);
if (failedChecks.length) {
  console.error(
    `crypto benchmark self-check failed: ${failedChecks.join(", ")}`
  );
  process.exit(1);
}

function percentile(sorted, pct) {
  if (!sorted.length) return 0;
  const rank = Math.round((pct / 100) * (sorted.length - 1));
  return sorted[rank];
}

function round(value, digits = 4) {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function summarize(samples, samplesCount, warmup, batch) {
  const sorted = [...samples].sort((a, b) => a - b);
  const totalMs = samples.reduce((sum, value) => sum + value, 0) * batch;
  const p50Ms = percentile(sorted, 50);
  const operations = samplesCount * batch;
  return {
    iterations: samplesCount,
    batch,
    operations,
    warmup,
    totalMs: round(totalMs, 3),
    nsPerOp: round(p50Ms * 1e6, 2),
    opsPerSec: p50Ms > 0 ? round(1000 / p50Ms, 1) : 0,
    p50Ms: round(p50Ms, 7),
    p95Ms: round(percentile(sorted, 95), 7),
    p99Ms: round(percentile(sorted, 99), 7),
    meanMs: round(totalMs / operations, 7),
    minMs: round(sorted[0] ?? 0, 7),
    maxMs: round(sorted[sorted.length - 1] ?? 0, 7),
  };
}

function measureSync(samplesCount, warmup, batch, fn) {
  for (let index = 0; index < warmup; index += 1) {
    for (let inner = 0; inner < batch; inner += 1) fn(index * batch + inner);
  }
  if (typeof globalThis.gc === "function") globalThis.gc();
  let checksum = 0;
  const samples = [];
  for (let index = 0; index < samplesCount; index += 1) {
    const base = index * batch;
    const start = process.hrtime.bigint();
    let sampleChecksum = 0;
    for (let inner = 0; inner < batch; inner += 1) {
      sampleChecksum += fn(base + inner) || 0;
    }
    const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
    samples.push(elapsedMs / batch);
    checksum += sampleChecksum;
  }
  return {
    summary: summarize(samples, samplesCount, warmup, batch),
    checksum,
    expected: samplesCount * batch,
  };
}

async function measureAsync(samplesCount, warmup, batch, fn) {
  for (let index = 0; index < warmup; index += 1) {
    for (let inner = 0; inner < batch; inner += 1)
      await fn(index * batch + inner);
  }
  if (typeof globalThis.gc === "function") globalThis.gc();
  let checksum = 0;
  const samples = [];
  for (let index = 0; index < samplesCount; index += 1) {
    const base = index * batch;
    const start = process.hrtime.bigint();
    let sampleChecksum = 0;
    for (let inner = 0; inner < batch; inner += 1) {
      sampleChecksum += (await fn(base + inner)) || 0;
    }
    const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
    samples.push(elapsedMs / batch);
    checksum += sampleChecksum;
  }
  return {
    summary: summarize(samples, samplesCount, warmup, batch),
    checksum,
    expected: samplesCount * batch,
  };
}

const syncWorkloads = [
  {
    id: "node.aesGcm.encrypt",
    samples: 300,
    warmup: 30,
    batch: 100,
    fn: () => {
      const cipher = createCipheriv("aes-256-gcm", AES_KEY_NODE, AES_IV_NODE);
      const out = Buffer.concat([
        cipher.update(PAYLOAD_BUFFER),
        cipher.final(),
        cipher.getAuthTag(),
      ]);
      return out.length > TAG_BYTES ? 1 : 0;
    },
  },
  {
    id: "node.aesGcm.decrypt",
    samples: 300,
    warmup: 30,
    batch: 100,
    fn: () => {
      const buffer = Buffer.from(nodeCiphertext);
      const decipher = createDecipheriv("aes-256-gcm", AES_KEY_NODE, AES_IV_NODE);
      decipher.setAuthTag(buffer.subarray(buffer.length - TAG_BYTES));
      const out = Buffer.concat([
        decipher.update(buffer.subarray(0, buffer.length - TAG_BYTES)),
        decipher.final(),
      ]);
      return out.length === PAYLOAD_BUFFER.length ? 1 : 0;
    },
  },
  {
    id: "node.sha256.hash",
    samples: 300,
    warmup: 30,
    batch: 500,
    fn: () =>
      createHash("sha256").update(PAYLOAD_BUFFER).digest().length === 32 ? 1 : 0,
  },
  {
    id: "node.hmac.create",
    samples: 300,
    warmup: 30,
    batch: 500,
    fn: () =>
      createHmac("sha256", AES_KEY_NODE).update(PAYLOAD_BUFFER).digest()
        .length === 32
        ? 1
        : 0,
  },
  {
    id: "decaf.obfuscation.obfuscate",
    samples: 15,
    warmup: 2,
    batch: 1,
    fn: () => {
      const out = Obfuscation.obfuscate("bench-secret", PAYLOAD_BUFFER);
      return out.length > 32 ? 1 : 0;
    },
  },
  {
    id: "decaf.obfuscation.deobfuscate",
    samples: 15,
    warmup: 2,
    batch: 1,
    fn: () => {
      const out = Obfuscation.deobfuscate("bench-secret", obfuscated);
      return out.length === PAYLOAD_BUFFER.length ? 1 : 0;
    },
  },
];

const asyncWorkloads = [
  {
    id: "webcrypto.aesGcm.encrypt",
    samples: 200,
    warmup: 20,
    batch: 50,
    fn: async () => {
      const out = await webSubtle.encrypt(
        { name: "AES-GCM", iv: AES_IV },
        webAesKey,
        PAYLOAD_BYTES
      );
      return out.byteLength > TAG_BYTES ? 1 : 0;
    },
  },
  {
    id: "webcrypto.aesGcm.decrypt",
    samples: 200,
    warmup: 20,
    batch: 50,
    fn: async () => {
      const out = await webSubtle.decrypt(
        { name: "AES-GCM", iv: AES_IV },
        webAesKey,
        webCiphertext
      );
      return out.byteLength === PAYLOAD_BYTES.length ? 1 : 0;
    },
  },
  {
    id: "webcrypto.sha256.digest",
    samples: 300,
    warmup: 30,
    batch: 100,
    fn: async () => {
      const out = await webSubtle.digest("SHA-256", PAYLOAD_BYTES);
      return out.byteLength === 32 ? 1 : 0;
    },
  },
  {
    id: "webcrypto.hmac.sign",
    samples: 300,
    warmup: 30,
    batch: 100,
    fn: async () => {
      const out = await webSubtle.sign("HMAC", webHmacKey, PAYLOAD_BYTES);
      return out.byteLength === 32 ? 1 : 0;
    },
  },
  {
    id: "decaf.subtle.aesGcm.encrypt",
    samples: 200,
    warmup: 20,
    batch: 50,
    fn: async () => {
      const out = await decafSubtle.encrypt(
        { name: "AES-GCM", iv: AES_IV },
        decafAesKey,
        PAYLOAD_BYTES
      );
      return out.byteLength > TAG_BYTES ? 1 : 0;
    },
  },
  {
    id: "decaf.subtle.hmac.verify",
    samples: 300,
    warmup: 30,
    batch: 100,
    fn: async () =>
      (await decafSubtle.verify(
        "HMAC",
        decafHmacKey,
        nodeHmac,
        PAYLOAD_BYTES
      ))
        ? 1
        : 0,
  },
  {
    id: "decaf.cryptoService.encryptPayload",
    samples: 150,
    warmup: 15,
    batch: 20,
    fn: async () => {
      const out = await cryptoService.encryptPayload(
        PAYLOAD_TEXT,
        "bench-key",
        keyB64
      );
      return out.encryptedData.length > 0 ? 1 : 0;
    },
  },
  {
    id: "decaf.cryptoService.decryptPayload",
    samples: 150,
    warmup: 15,
    batch: 20,
    fn: async () => {
      const out = await cryptoService.decryptPayload(
        serviceEncrypted.encryptedData,
        keyB64
      );
      return out.length === PAYLOAD_TEXT.length ? 1 : 0;
    },
  },
];

const workloads = {};
for (const workload of syncWorkloads) {
  const { summary, checksum, expected } = measureSync(
    workload.samples,
    workload.warmup,
    workload.batch,
    workload.fn
  );
  if (checksum !== expected) {
    console.error(`crypto benchmark checksum mismatch in ${workload.id}`);
    process.exit(1);
  }
  workloads[workload.id] = summary;
}
for (const workload of asyncWorkloads) {
  const { summary, checksum, expected } = await measureAsync(
    workload.samples,
    workload.warmup,
    workload.batch,
    workload.fn
  );
  if (checksum !== expected) {
    console.error(`crypto benchmark checksum mismatch in ${workload.id}`);
    process.exit(1);
  }
  workloads[workload.id] = summary;
}

const payload = {
  schemaVersion: "crypto-bench@1",
  issue: "SAA-5425",
  module: packageJson.name,
  version: packageJson.version,
  environment: {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    cpu: cpus()[0]?.model ?? "unknown",
    generatedAt: new Date().toISOString(),
  },
  reproduction:
    "npm run build && node --expose-gc bench/run-crypto-bench.mjs --update",
  methodology:
    "Built CJS artifacts (`lib/cjs`). Batched samples on an already-warmed runtime measured with process.hrtime.bigint(); GC runs once after warmup when --expose-gc is passed. Each reported per-op value is the sample median of elapsed/batch; checksums validate every operation, and selfChecks cross-validate WebCrypto/Node parity plus decaf wrapper round-trips. Ratio-based, opt-in only; no CI gate by default.",
  budgets: {
    latencyRegressionRatio: 2.5,
  },
  selfChecks,
  workloads,
};

const roundValue = (value) => round(value, 4);

if (updateBaseline) {
  mkdirSync(dirname(baselinePath), { recursive: true });
  writeFileSync(baselinePath, `${JSON.stringify(payload, null, 2)}\n`);
  console.log(`updated baseline ${baselinePath}`);
}

if (checkBaseline) {
  const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
  const failures = [];
  for (const [id, current] of Object.entries(payload.workloads)) {
    const reference = baseline.workloads?.[id];
    if (!reference) {
      failures.push(`${id}: missing from baseline (run bench:crypto:update)`);
      continue;
    }
    if (current.p50Ms <= 0 || reference.p50Ms <= 0) continue;
    const ratio = current.p50Ms / reference.p50Ms;
    const limit = baseline.budgets?.latencyRegressionRatio ?? 2.5;
    if (ratio > limit) {
      failures.push(
        `${id}: p50 ${current.p50Ms}ms is ${ratio.toFixed(2)}x baseline ${reference.p50Ms}ms (limit ${limit}x)`
      );
    }
  }
  for (const id of Object.keys(baseline.workloads || {})) {
    if (!payload.workloads[id]) {
      failures.push(`${id}: present in baseline but missing from current run`);
    }
  }
  for (const [check, ok] of Object.entries(payload.selfChecks)) {
    if (!ok) failures.push(`self-check failed: ${check}`);
  }
  if (failures.length) {
    console.error("crypto benchmark regression check failed:");
    for (const failure of failures) console.error(` - ${failure}`);
    process.exit(1);
  }
  console.log(
    `crypto benchmark check passed (${Object.keys(payload.workloads).length} workloads)`
  );
}

console.log(
  JSON.stringify(
    {
      schemaVersion: payload.schemaVersion,
      module: payload.module,
      selfChecks: payload.selfChecks,
      workloads: Object.fromEntries(
        Object.entries(payload.workloads).map(([id, value]) => [
          id,
          {
            nsPerOp: roundValue(value.nsPerOp),
            opsPerSec: value.opsPerSec,
            p50Ms: value.p50Ms,
            p95Ms: value.p95Ms,
          },
        ])
      ),
    },
    null,
    2
  )
);
