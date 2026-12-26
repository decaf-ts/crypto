import type { ModelBuilder } from "@decaf-ts/decorator-validation";
import type { encrypt, SecretFunction } from "../integration/decorators";

declare module "@decaf-ts/decorator-validation" {
  export interface ModelBuilder<M> {
    encrypt<N extends keyof M>(
      attr: N,
      secret: string | SecretFunction,
      algorithm: Parameters<typeof encrypt>[1]
    ): ModelBuilder<M>;
    decorateClass(decorator: ClassDecorator): ModelBuilder<M>;
  }
}
