/**
 * @description Crypto `ModelBuilder` extension for encrypted properties
 * @summary Augments the `@decaf-ts/decorator-validation` `ModelBuilder`
 * interface with the `encrypt` helper and registers the runtime implementation
 * in the shared `Metadata` `DecoratorCategories.MODEL_BUILDER` category at
 * import time. Model builders discover the helper automatically through that
 * category; no separate setup step exists. `package.json#sideEffects` declares
 * the root, overrides index, and this module as intentional import-time
 * registrations.
 * @memberOf module:@decaf-ts/crypto
 */
import "@decaf-ts/decorator-validation";
import type { Model } from "@decaf-ts/decorator-validation";
import type { ModelBuilder } from "@decaf-ts/decorator-validation";
import { DecoratorCategories, Metadata } from "@decaf-ts/decoration";
import { encrypt, type SecretFunction } from "../integration/decorators";

declare module "@decaf-ts/decorator-validation" {
  export interface ModelBuilder<M> {
    /**
     * @description Marks a model property as encrypted with the supplied secret
     * @summary Applies the `@encrypt()` property decorator through the builder's
     * attribute builder and returns the originating model builder for chaining.
     * @template M The model type under construction.
     * @template N The model property key.
     * @param {N} attr - The model property to encrypt.
     * @param {string | SecretFunction} secret - The encryption secret or secret resolver.
     * @param {AesCbcParams | AesCtrParams | AesGcmParams | AlgorithmIdentifier | RsaOaepParams} algorithm - The encryption algorithm.
     * @returns {ModelBuilder<M>} The builder instance for chaining.
     */
    encrypt<N extends keyof M>(
      attr: N,
      secret: string | SecretFunction,
      algorithm: Parameters<typeof encrypt>[1]
    ): ModelBuilder<M>;
  }
}

/**
 * @description Resolves an existing attribute builder for a model property
 * @summary Returns the stored `AttributeBuilder` from the model builder's
 * attributes map, creating one through `builder.attribute(attr, Object)` when
 * absent so repeated decorator calls share one attribute builder.
 * @template M The model type under construction.
 * @template N The model property key.
 * @param {ModelBuilder<M>} builder - The model builder being extended.
 * @param {N} attr - The model property key.
 * @returns {any} The existing or newly created attribute builder for `attr`.
 * @function ensureAttributeBuilder
 * @memberOf module:@decaf-ts/crypto
 */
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

/**
 * @description Applies a property decorator through a model builder attribute
 * @summary Ensures the attribute builder exists, applies `decorator` to it, and
 * returns the original model builder so calls remain chainable.
 * @template M The model type under construction.
 * @template N The model property key.
 * @param {ModelBuilder<M>} builder - The model builder being extended.
 * @param {N} attr - The model property receiving the decorator.
 * @param {PropertyDecorator} decorator - The property decorator to apply.
 * @returns {ModelBuilder<M>} The original model builder for chaining.
 * @function applyDecorator
 * @memberOf module:@decaf-ts/crypto
 */
const applyDecorator = <M extends Model, N extends keyof M>(
  builder: ModelBuilder<M>,
  attr: N,
  decorator: PropertyDecorator
) => {
  ensureAttributeBuilder(builder, attr).decorate(decorator);
  return builder;
};

/**
 * @description Implements the `ModelBuilder.encrypt` helper
 * @summary Applies the `@encrypt()` decorator for `attr` through the model
 * builder's attribute builder and returns the builder for chaining.
 * @param {ModelBuilder<any>} this - The model builder being extended.
 * @param {any} attr - The model property to encrypt.
 * @param {string | SecretFunction} secret - The encryption secret or secret resolver.
 * @param {AesCbcParams | AesCtrParams | AesGcmParams | AlgorithmIdentifier | RsaOaepParams} algorithm - The encryption algorithm.
 * @returns {ModelBuilder<any>} The model builder instance for chaining.
 * @function encryptBuilder
 * @memberOf module:@decaf-ts/crypto
 */
const encryptBuilder = function (
  this: ModelBuilder<any>,
  attr: any,
  secret: string | SecretFunction,
  algorithm: Parameters<typeof encrypt>[1]
) {
  return applyDecorator(this, attr, encrypt(secret, algorithm));
};

/**
 * @description Registers the `encrypt` ModelBuilder helper at import time
 * @summary Adds `encryptBuilder` to the shared `Metadata`
 * `DecoratorCategories.MODEL_BUILDER` registry so `ModelBuilder` discovers
 * `encrypt` automatically.
 * @memberOf module:@decaf-ts/crypto
 */
Metadata.registerDecorator(
  DecoratorCategories.MODEL_BUILDER,
  "encrypt",
  encryptBuilder
);
