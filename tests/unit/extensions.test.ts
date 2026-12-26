import { it } from "@decaf-ts/for-testing";
import { Metadata } from "@decaf-ts/decoration";
import { ModelBuilder } from "@decaf-ts/decorator-validation";
import {
  CRYPTO_EXTENSION,
  installCrypto,
  uninstallCrypto,
} from "../../src/index";
import { CryptoKeys } from "../../src/integration/constants";

const prototype = ModelBuilder.prototype as unknown as Record<string, unknown>;

describe("crypto explicit-install facade", () => {
  afterEach(() => {
    uninstallCrypto();
  });

  it("leaves ModelBuilder.prototype.encrypt undefined on import", () => {
    expect(prototype.encrypt).toBeUndefined();
  });

  it("installs idempotently and returns a stable handle", () => {
    const first = installCrypto();
    const second = installCrypto();

    expect(first).toBe(second);
    expect(first.name).toBe(CRYPTO_EXTENSION);
    expect(typeof prototype.encrypt).toBe("function");
  });

  it("stamps CryptoKeys.ENCRYPTED metadata after install", () => {
    installCrypto();

    const builder = ModelBuilder.builder();
    builder.setName("ExplicitInstallCryptoModel");
    builder.string("ssn");
    builder.encrypt("ssn", "secret", { name: "AES-GCM" });

    const Dynamic = builder.build();

    expect(
      Metadata.get(Dynamic, Metadata.key(CryptoKeys.ENCRYPTED, "ssn"))
    ).toBeDefined();
  });

  it("removes the extension on dispose and allows a fresh install", () => {
    const first = installCrypto();
    first.dispose();

    expect(prototype.encrypt).toBeUndefined();

    const second = installCrypto();
    expect(second).not.toBe(first);
    expect(typeof prototype.encrypt).toBe("function");
  });

  it("removes the extension via uninstallCrypto and is safe to repeat", () => {
    installCrypto();
    expect(typeof prototype.encrypt).toBe("function");

    uninstallCrypto();
    expect(prototype.encrypt).toBeUndefined();

    expect(() => uninstallCrypto()).not.toThrow();
    expect(prototype.encrypt).toBeUndefined();
  });
});
