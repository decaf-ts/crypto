import createCliProgram from "../../src/cli";
import legacyCreateCliProgram from "../../src/cli-module";

describe("crypto cli entrypoint", () => {
  it("exposes the same createCliProgram from ./cli and the legacy shim", () => {
    expect(typeof createCliProgram).toBe("function");
    expect(legacyCreateCliProgram).toBe(createCliProgram);

    const program = createCliProgram();
    expect(program.name()).toBe("crypto");
    expect(program.commands.map((command) => command.name()).sort()).toEqual([
      "decrypt",
      "deobfuscate",
      "encrypt",
      "obfuscate",
    ]);
  });

  it("declares the ./cli subpath export and benchmark scripts", () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const pkg = require("../../package.json") as {
      exports: Record<
        string,
        {
          import?: { types?: string; default?: string };
          require?: { types?: string; default?: string };
          default?: string;
        }
      >;
      scripts: Record<string, string>;
    };

    expect(pkg.exports["./cli"]).toEqual({
      import: {
        types: "./lib/types/cli/index.d.mts",
        default: "./lib/esm/cli/index.js",
      },
      require: {
        types: "./lib/types/cli/index.d.cts",
        default: "./lib/cjs/cli/index.cjs",
      },
      default: "./lib/esm/cli/index.js",
    });
    expect(pkg.scripts["bench:crypto"]).toBe(
      "node --expose-gc bench/run-crypto-bench.mjs"
    );
    expect(pkg.scripts["bench:crypto:check"]).toBe(
      "node --expose-gc bench/run-crypto-bench.mjs --check"
    );
    expect(pkg.scripts["bench:crypto:update"]).toBe(
      "node --expose-gc bench/run-crypto-bench.mjs --update"
    );
  });
});
