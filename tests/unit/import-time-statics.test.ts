import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { it } from "@decaf-ts/for-testing";
import { DecoratorCategories, Metadata } from "@decaf-ts/decoration";
import { ModelBuilder } from "@decaf-ts/decorator-validation";
import * as entry from "../../src";
import { CryptoKeys } from "../../src/integration/constants";

const PACKAGE_ROOT = resolve(__dirname, "../..");
const PACKAGE_VERSION = JSON.parse(
  readFileSync(resolve(PACKAGE_ROOT, "package.json"), "utf8")
).version as string;

const ROOT_EXPORTS = [
  "COMMIT",
  "FULL_VERSION",
  "PACKAGE_NAME",
  "VERSION",
  "getCrypto",
  "getSubtle",
];

const REMOVED_EXPORTS = [
  "installCrypto",
  "uninstallCrypto",
  "CRYPTO_EXTENSION",
  "CryptoInstallation",
] as const;

const EXPECTED_SIDE_EFFECTS = [
  "./lib/esm/index.js",
  "./lib/cjs/index.cjs",
  "./lib/esm/overrides/index.js",
  "./lib/cjs/overrides/index.cjs",
  "./lib/esm/overrides/ModelBuilderExtensions.js",
  "./lib/cjs/overrides/ModelBuilderExtensions.cjs",
];

type ModuleKind = "esm" | "cjs";

function probeScript(moduleKind: ModuleKind, body: string): string {
  const header =
    moduleKind === "esm"
      ? [
          'import { DecoratorCategories, Metadata } from "@decaf-ts/decoration";',
          'import { ModelBuilder } from "@decaf-ts/decorator-validation";',
          `import { CryptoKeys } from ${JSON.stringify(
            pathToFileURL(
              resolve(PACKAGE_ROOT, "lib/esm/integration/constants.js")
            ).href
          )};`,
          `import * as mod from ${JSON.stringify(
            pathToFileURL(resolve(PACKAGE_ROOT, "lib/esm/index.js")).href
          )};`,
        ]
      : [
          'const { DecoratorCategories, Metadata } = require("@decaf-ts/decoration");',
          'const { ModelBuilder } = require("@decaf-ts/decorator-validation");',
          `const { CryptoKeys } = require(${JSON.stringify(
            resolve(PACKAGE_ROOT, "lib/cjs/integration/constants.cjs")
          )});`,
          `const mod = require(${JSON.stringify(
            resolve(PACKAGE_ROOT, "lib/cjs/index.cjs")
          )});`,
        ];
  return [...header, body].join("\n");
}

function runFreshProcess(moduleKind: ModuleKind, body: string): any {
  const args =
    moduleKind === "esm"
      ? ["--input-type=module", "-e", probeScript(moduleKind, body)]
      : ["-e", probeScript(moduleKind, body)];
  const output = execFileSync(process.execPath, args, {
    cwd: PACKAGE_ROOT,
    encoding: "utf8",
  });
  return JSON.parse(output.trim());
}

function freshImportProbe(moduleKind: ModuleKind) {
  return runFreshProcess(
    moduleKind,
    `
const builder = ModelBuilder.builder();
builder.setName("FreshCryptoBuilderModel");
builder.string("ssn");
builder.encrypt("ssn", "secret", { name: "AES-GCM" });
const Built = builder.build();

console.log(JSON.stringify({
  version: mod.VERSION,
  packageName: mod.PACKAGE_NAME,
  exportKeys: Object.keys(mod).sort(),
  exports: Object.fromEntries(${JSON.stringify(REMOVED_EXPORTS)}.map((name) => [name, typeof mod[name]])),
  prototypeEncrypt: typeof ModelBuilder.prototype.encrypt,
  modelBuilderCategory: typeof Metadata.decorators(DecoratorCategories.MODEL_BUILDER).encrypt,
  instanceEncrypt: typeof builder.encrypt,
  encryptedMetadata: !!Metadata.get(Built, Metadata.key(CryptoKeys.ENCRYPTED, "ssn")),
}));
`
  );
}

describe("crypto import-time ModelBuilder contract", () => {
  it("registers encrypt in the Metadata MODEL_BUILDER category on source import", () => {
    const registered = Metadata.decorators(
      DecoratorCategories.MODEL_BUILDER
    ) as Record<string, any>;
    expect(typeof registered.encrypt).toBe("function");
    expect(typeof (ModelBuilder.builder() as any).encrypt).toBe("function");
    expect(typeof (ModelBuilder.prototype as any).encrypt).toBe("undefined");
  });

  it("stamps CryptoKeys.ENCRYPTED metadata through the builder helper", () => {
    const builder = ModelBuilder.builder();
    builder.setName("CryptoImportTimeBuilderModel");
    builder.string("ssn");
    builder.encrypt("ssn", "secret", { name: "AES-GCM" });
    const Dynamic = builder.build();

    expect(
      Metadata.get(Dynamic, Metadata.key(CryptoKeys.ENCRYPTED, "ssn"))
    ).toBeDefined();
  });

  it("removes install/uninstall exports and the extensions module", () => {
    for (const name of REMOVED_EXPORTS) {
      expect((entry as any)[name]).toBeUndefined();
    }
    expect(existsSync(resolve(PACKAGE_ROOT, "src/extensions.ts"))).toBe(false);
    expect(
      existsSync(resolve(PACKAGE_ROOT, "tests/unit/extensions.test.ts"))
    ).toBe(false);
  });

  it("preserves the P2-7 CLI split and benchmark fixture", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(PACKAGE_ROOT, "package.json"), "utf8")
    );
    expect(pkg.exports["./cli"]).toBeDefined();
    expect(pkg.bin["decaf-crypto"]).toBe("lib/cjs/bin/cli.cjs");
    expect(pkg.scripts["bench:crypto"]).toContain("bench/run-crypto-bench.mjs");
    for (const relative of [
      "src/cli/index.ts",
      "tests/unit/cli-entrypoint.test.ts",
      "bench/run-crypto-bench.mjs",
      "tests/fixtures/bench",
    ]) {
      expect(existsSync(resolve(PACKAGE_ROOT, relative))).toBe(true);
    }
  });

  it("declares truthful sideEffects entries backed by source and built outputs", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(PACKAGE_ROOT, "package.json"), "utf8")
    );
    expect(Array.isArray(pkg.sideEffects)).toBe(true);
    const sideEffects: string[] = pkg.sideEffects;
    for (const expected of EXPECTED_SIDE_EFFECTS) {
      expect(sideEffects).toContain(expected);
    }
    const builtAvailable = existsSync(resolve(PACKAGE_ROOT, "lib/esm"));
    for (const entryPath of sideEffects) {
      const builtPath = resolve(PACKAGE_ROOT, entryPath);
      const rel = entryPath.replace(/^\.\/lib\/(esm|cjs)\//, "");
      const sourceBase = rel.replace(/\.(js|cjs)$/, "");
      expect(
        [`src/${sourceBase}.ts`, `src/${sourceBase}/index.ts`].some((p) =>
          existsSync(resolve(PACKAGE_ROOT, p))
        )
      ).toBe(true);
      if (builtAvailable) {
        expect(existsSync(builtPath)).toBe(true);
      }
    }
  });

  for (const moduleKind of ["esm", "cjs"] as const) {
    it(`wires encrypt and removes install APIs on a fresh ${moduleKind} import`, () => {
      const result = freshImportProbe(moduleKind);

      expect(result.version).toBe(PACKAGE_VERSION);
      expect(result.packageName).toBe("@decaf-ts/crypto");
      expect(result.exportKeys).toEqual(ROOT_EXPORTS);
      for (const name of REMOVED_EXPORTS) {
        expect(result.exports[name]).toBe("undefined");
      }
      expect(result.prototypeEncrypt).toBe("undefined");
      expect(result.modelBuilderCategory).toBe("function");
      expect(result.instanceEncrypt).toBe("function");
      expect(result.encryptedMetadata).toBe(true);
    });
  }
});
