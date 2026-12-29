/**
 * @module @decaf-ts/crypto/cli
 * @description Optional CLI entry point for `@decaf-ts/crypto` (subpath `@decaf-ts/crypto/cli`),
 * backing the `decaf-crypto` bin.
 */
import { Command } from "commander";

import { encryptCmd, decryptCmd } from "./data-commands";
import { obfuscateCmd, deobfuscateCmd } from "./obfuscate-commands";

/**
 * @description Creates the command-line interface program for the crypto module.
 * @summary This function initializes a `commander` program and adds the `encrypt`, `decrypt`, `obfuscate`, and `deobfuscate` commands to it. Each command is configured with its own set of options and actions.
 * @returns {Command} The configured `commander` program.
 * @function createCliProgram
 * @memberOf module:@decaf-ts/crypto
 */
export default function createCliProgram() {
  const program = new Command();
  program.name("crypto");
  program.description(
    "Exposes several commands for cryptographic functionality."
  );
  program.addCommand(encryptCmd);
  program.addCommand(decryptCmd);
  program.addCommand(obfuscateCmd);
  program.addCommand(deobfuscateCmd);
  return program;
}
