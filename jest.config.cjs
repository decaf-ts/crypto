const path = require("path");

const config = {
  verbose: true,
  rootDir: __dirname,
  transform: {
    "^.+\\.ts$": "ts-jest",
    "node_modules/jose/.+\\.js$": "ts-jest", // Apply ts-jest to jose's js files
  },
  testEnvironment: "node",
  // PR-1 (SAA-1083) JwtService suites: unit (jwt-service.test.ts) +
  // integration (jwt-verify.test.ts, mock JWKS via tests/helpers/jwks.ts).
  // PR-2 (SAA-1084) cross-adapter matrix + platform-guard suites live under
  // tests/unit (cross-adapter-matrix.test.ts, cross-adapter-platform-guard.test.ts)
  // and are picked up by the standard tests/ pattern below.
  testRegex: "/tests/.*\\.(test|spec)\\.(ts|tsx)$",
  moduleFileExtensions: ["ts", "tsx", "js", "jsx", "json", "node"],
  transformIgnorePatterns: ["node_modules/(?!(jose)/)"],
  moduleNameMapper: {
    "^@decaf-ts/core/ram$": "<rootDir>/node_modules/@decaf-ts/core/lib/cjs/ram/index.cjs",
    // Linked-workspace guard: `node_modules/@decaf-ts/core/lib` is a symlink to
    // the sibling core repo, so its bare `@decaf-ts/logging` import resolves to
    // core's nested copy while crypto's test imports its own copy. Two physical
    // copies mean two `Logging` singletons, and a spy on `Logging.get()` in
    // crypto observes a different instance from the logger `JwtService` emits
    // through core. Pin `@decaf-ts/logging` to crypto's copy so the whole test
    // graph shares one instance without relying on `--preserve-symlinks`.
    "^@decaf-ts/logging$": "<rootDir>/node_modules/@decaf-ts/logging",
  },
  collectCoverage: false,
  coverageDirectory: "./workdocs/reports/coverage",
  collectCoverageFrom: ["src/**/*.{js,jsx,ts,tsx}", "!src/bin/**/*"],
  reporters: ["default"],
  watchman: false,
};

module.exports = config;
