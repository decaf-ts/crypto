import { defineExtension } from "@decaf-ts/decoration";
import { Model, ModelBuilder } from "@decaf-ts/decorator-validation";
import { encrypt, SecretFunction } from "./integration/decorators";

/**
 * @description Extension pack identifier for `@decaf-ts/crypto`
 * @summary Name used when registering the crypto ModelBuilder extension with the decoration registry
 * @const CRYPTO_EXTENSION
 * @memberOf module:crypto
 */
export const CRYPTO_EXTENSION = "@decaf-ts/crypto";

const ensureAttributeBuilder = <M extends Model, N extends keyof M>(
  builder: ModelBuilder<M>,
  attr: N
) => {
  const attributes = (builder as any).attributes as
    | Map<keyof M, any>
    | undefined;
  if (attributes?.has(attr)) return attributes.get(attr);
  return (builder as any).attribute(attr, Object);
};

const applyDecorator = <M extends Model, N extends keyof M>(
  builder: ModelBuilder<M>,
  attr: N,
  decorator: PropertyDecorator
) => {
  ensureAttributeBuilder(builder, attr).decorate(decorator);
  return builder;
};

const encryptBuilder = function (
  this: ModelBuilder<any>,
  attr: any,
  secret: string | SecretFunction,
  algorithm: Parameters<typeof encrypt>[1]
) {
  return applyDecorator(this, attr, encrypt(secret, algorithm));
};

/**
 * @description Installation handle returned by {@link installCrypto}
 * @summary Carries the extension name and disposes the installed crypto ModelBuilder extension.
 * @interface CryptoInstallation
 * @memberOf module:crypto
 */
export interface CryptoInstallation {
  readonly name: string;
  dispose(): void;
}

let installation: CryptoInstallation | undefined;

/**
 * @description Installs the crypto ModelBuilder extension
 * @summary Adds the `ModelBuilder.encrypt` prototype extension. Idempotent: repeated calls return the existing installation.
 * @returns {CryptoInstallation} The active installation handle.
 * @function installCrypto
 * @memberOf module:crypto
 */
export function installCrypto(): CryptoInstallation {
  if (installation) return installation;
  let disposer: (() => void) | undefined = defineExtension(
    ModelBuilder,
    "prototype",
    "encrypt",
    encryptBuilder,
    {
      owner: CRYPTO_EXTENSION,
      onConflict: "override",
    }
  );
  const handle: CryptoInstallation = {
    name: CRYPTO_EXTENSION,
    dispose() {
      disposer?.();
      disposer = undefined;
      if (installation === handle) installation = undefined;
    },
  };
  installation = handle;
  return handle;
}

/**
 * @description Uninstalls the crypto ModelBuilder extension
 * @summary Disposes the active installation and clears cached registration so a later install re-registers the extension.
 * @function uninstallCrypto
 * @memberOf module:crypto
 */
export function uninstallCrypto(): void {
  installation?.dispose();
}
