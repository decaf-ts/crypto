import { Command } from "commander";
import fs from "fs";

import { CryptoService } from "../integration/services/CryptoService";
import { InternalError } from "@decaf-ts/db-decorators";
import { logger } from "./logger";

/**
 * @description A command for encrypting data or file content.
 * @summary This command provides options to encrypt a string or the content of a file using AES-GCM with configurable key length and IV length. The output can be written to a file or printed to the console.
 * @command encrypt
 * @memberOf module:@decaf-ts/crypto
 */
export const encryptCmd = new Command("encrypt")
  .option("-f, --file <string>", "Encrypt the content of a file.")
  .option("-d, --data <string>", "Encrypt the provided string data.")
  .option(
    "-o, --out <string>",
    "Output path. If not provided, prints to console for --data, or encrypts in place for --file."
  )
  .option("-s, --secret <string>", "REQUIRED: The encryption secret.")
  .option(
    "-l, --key-length <number>",
    "AES key length in bits (128, 192, or 256).",
    "256"
  )
  .option(
    "-i, --iv-length <number>",
    "IV length in bytes (default 12 for AES-GCM).",
    "12"
  )
  .description("Encrypts data or file content using AES-GCM.")
  .action(async (options: any) => {
    const log = logger.for("encrypt-command");
    const { file, data, out, secret, keyLength, ivLength } = options;

    if (!secret) {
      log.error("Error: --secret is required for encryption.");
      process.exit(1);
    }

    const inputCount = [file, data].filter(Boolean).length;
    if (inputCount === 0) {
      log.error("Error: One of --file or --data must be provided.");
      process.exit(1);
    }
    if (inputCount > 1) {
      log.error("Error: Only one of --file or --data can be provided.");
      process.exit(1);
    }

    const keyLengthNum = parseInt(keyLength, 10);
    if (keyLengthNum !== 128 && keyLengthNum !== 192 && keyLengthNum !== 256) {
      log.error("Error: Invalid key length. Must be 128, 192, or 256.");
      process.exit(1);
    }

    let contentToProcess: string;
    let outputPath: string | undefined;

    if (file) {
      contentToProcess = fs.readFileSync(file, "utf-8");
      outputPath = out || file;
    } else {
      contentToProcess = data;
      outputPath = out;
    }

    try {
      const cryptoService = new CryptoService();
      await cryptoService.boot({
        aesGcm: { length: keyLengthNum },
        ivLength: parseInt(ivLength, 10),
      });

      // Encrypt the content using simple API
      const result = await cryptoService.encrypt(contentToProcess, secret);

      // Output includes IV and salt for decryption
      const output = JSON.stringify({
        encryptedData: result.encryptedData,
        iv: result.iv,
        salt: result.salt,
      });

      if (outputPath) {
        fs.writeFileSync(outputPath, output);
        log.info(`Encrypted content written to ${outputPath}.`);
      } else {
        console.log(output);
      }
    } catch (e: any) {
      log.error(`Encryption failed: ${e.message}`);
      process.exit(1);
    }
  });

/**
 * @description A command for decrypting data or file content.
 * @summary This command provides options to decrypt encrypted JSON data or the content of a file using AES-GCM with configurable key length and IV length. The output can be written to a file or printed to the console.
 * @command decrypt
 * @memberOf module:@decaf-ts/crypto
 */
export const decryptCmd = new Command("decrypt")
  .option(
    "-f, --file <string>",
    "Decrypt the content of a file (JSON format with encryptedData, iv)."
  )
  .option(
    "-d, --data <string>",
    "Decrypt the provided JSON data (with encryptedData, iv)."
  )
  .option(
    "-o, --out <string>",
    "Output path. If not provided, prints to console for --data, or decrypts in place for --file."
  )
  .option("-s, --secret <string>", "REQUIRED: The decryption secret.")
  .option(
    "-l, --key-length <number>",
    "AES key length in bits (128, 192, or 256).",
    "256"
  )
  .option(
    "-i, --iv-length <number>",
    "IV length in bytes (default 12 for AES-GCM).",
    "12"
  )
  .description("Decrypts data or file content using AES-GCM.")
  .action(async (options: any) => {
    const log = logger.for("decrypt-command");
    const { file, data, out, secret, keyLength, ivLength } = options;

    if (!secret) {
      log.error("Error: --secret is required for decryption.");
      process.exit(1);
    }

    const inputCount = [file, data].filter(Boolean).length;
    if (inputCount === 0) {
      log.error("Error: One of --file or --data must be provided.");
      process.exit(1);
    }
    if (inputCount > 1) {
      log.error("Error: Only one of --file or --data can be provided.");
      process.exit(1);
    }

    const keyLengthNum = parseInt(keyLength, 10);
    if (keyLengthNum !== 128 && keyLengthNum !== 192 && keyLengthNum !== 256) {
      log.error("Error: Invalid key length. Must be 128, 192, or 256.");
      process.exit(1);
    }

    let encryptedInput: string;
    let outputPath: string | undefined;

    if (file) {
      encryptedInput = fs.readFileSync(file, "utf-8");
      outputPath = out || file;
    } else {
      encryptedInput = data;
      outputPath = out;
    }

    try {
      // Parse the encrypted JSON input
      let parsed: {
        encryptedData: string;
        iv: string;
        keyId?: string;
        salt?: string;
      };
      try {
        parsed = JSON.parse(encryptedInput);
      } catch {
        throw new InternalError(
          "Invalid encrypted data format. Expected JSON with encryptedData and iv fields."
        );
      }

      if (!parsed.encryptedData || !parsed.iv) {
        throw new InternalError(
          "Invalid encrypted data. Missing encryptedData or iv field."
        );
      }

      const cryptoService = new CryptoService();
      await cryptoService.boot({
        aesGcm: { length: parseInt(keyLength, 10) },
        ivLength: parseInt(ivLength, 10),
      });

      // Decrypt the content using simple API with salt
      const salt = parsed.salt;
      if (!salt) {
        throw new InternalError(
          "Missing salt in encrypted data. Salt is required for decryption."
        );
      }
      const decryptedContent = await cryptoService.decrypt(
        parsed.encryptedData,
        secret,
        salt
      );

      if (outputPath) {
        fs.writeFileSync(outputPath, decryptedContent);
        log.info(`Decrypted content written to ${outputPath}.`);
      } else {
        console.log(decryptedContent);
      }
    } catch (e: any) {
      log.error(`Decryption failed: ${e.message}`);
      process.exit(1);
    }
  });
