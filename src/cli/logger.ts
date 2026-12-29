/**
 * @module @decaf-ts/crypto/cli/logger
 * @description Logger scoped to the crypto CLI.
 */
import { Logging } from "@decaf-ts/logging";

/**
 * @description Logger instance for the crypto CLI
 * @constant logger
 * @memberOf module:@decaf-ts/crypto
 */
export const logger = Logging.for("crypto-cli");
