import { Command } from "commander";
import fs from "fs";
import path from "path";

import { findAssetDirs, processTargets } from "./files";
import { logger } from "./logger";

/**
 * @description A command for obfuscating files or directories.
 * @summary This command obfuscates files by encrypting and compressing them. It can target specific files or directories, or automatically find and process 'assets' directories. It also provides options for removing the original files.
 * @command obfuscate
 * @memberOf module:@decaf-ts/crypto
 */
export const obfuscateCmd = new Command("obfuscate")
  .option("-s, --secret <string>", "REQUIRED: The encryption secret.")
  .option(
    "-r, --root <string>",
    "Root directory to search for 'assets' folders if no specific targets are provided. Defaults to current working directory.",
    process.cwd()
  )
  .option(
    "-t, --target <string>",
    "A specific file or directory to obfuscate. Can be used multiple times."
  )
  .option(
    "-T, --targets <string>",
    "Comma-separated list of files or directories to obfuscate."
  )
  .option(
    "--remove-original",
    "Deletes original files after obfuscation. Defaults to false.",
    false
  )
  .option(
    "--remove-original-in <string>",
    "Comma-separated list of directory names. Original files within these directories will be removed after obfuscation. Applies only if '--remove-original' is not set to true."
  )
  .option(
    "--keep-original",
    "Keeps original files, overriding '--remove-original' and '--remove-original-in'. Defaults to false.",
    false
  )
  .description("Obfuscates files or directories containing assets.")
  .action(async (options) => {
    const log = logger.for("obfuscate-command");
    const {
      secret,
      root,
      target,
      targets,
      removeOriginal,
      removeOriginalIn,
      keepOriginal,
    } = options;

    if (!secret) {
      log.error("Error: --secret is required for obfuscation.");
      process.exit(1);
    }

    let effectiveRemoveOriginal = removeOriginal;
    if (keepOriginal) {
      effectiveRemoveOriginal = false;
    }

    const removeOriginalInArray = removeOriginalIn
      ? removeOriginalIn.split(",")
      : [];

    const resolvedTargets: string[] = [];
    if (target) {
      resolvedTargets.push(target);
    }
    if (targets) {
      resolvedTargets.push(...targets.split(","));
    }

    if (resolvedTargets.length === 0) {
      // Replicate `obfuscate-prompts.cjs` logic to find asset dirs
      const searchRoots = [
        path.join(root, "lib"),
        path.join(root, "dist"),
        path.join(root, "src"),
      ].filter((p) => fs.existsSync(p));
      for (const searchRoot of searchRoots) {
        resolvedTargets.push(...findAssetDirs(searchRoot));
      }
    }

    const existingTargets = Array.from(
      new Set(resolvedTargets.filter((t) => fs.existsSync(t)))
    );

    if (existingTargets.length === 0) {
      log.error(
        `No valid target files or directories found for obfuscation. Searched in: ${resolvedTargets.join(", ")}`
      );
      process.exit(1);
    }

    log.info(`Obfuscating files under: ${existingTargets.join(", ")}`);
    try {
      const processedCount = await processTargets(
        existingTargets,
        secret,
        "obfuscate",
        effectiveRemoveOriginal,
        removeOriginalInArray,
        log
      );
      log.info(`Successfully obfuscated ${processedCount} file(s).`);
    } catch {
      process.exit(1);
    }
  });

/**
 * @description A command for deobfuscating files or directories.
 * @summary This command deobfuscates files that were previously obfuscated. It can target specific files or directories, or automatically find and process 'assets' directories containing '.enc' files. It also provides options for removing the original encrypted files.
 * @command deobfuscate
 * @memberOf module:@decaf-ts/crypto
 */
export const deobfuscateCmd = new Command("deobfuscate")
  .option("-s, --secret <string>", "REQUIRED: The decryption secret.")
  .option(
    "-r, --root <string>",
    "Root directory to search for 'assets' folders if no specific targets are provided. Defaults to current working directory.",
    process.cwd()
  )
  .option(
    "-t, --target <string>",
    "A specific file or directory to deobfuscate. Can be used multiple times."
  )
  .option(
    "-T, --targets <string>",
    "Comma-separated list of files or directories to deobfuscate."
  )
  .option(
    "--remove-original",
    "Deletes original .enc files after deobfuscation. Defaults to false.",
    false
  )
  .option(
    "--remove-original-in <string>",
    "Comma-separated list of directory names. Original .enc files within these directories will be removed after deobfuscation. Applies only if '--remove-original' is not set to true."
  )
  .option(
    "--keep-original",
    "Keeps original .enc files, overriding '--remove-original' and '--remove-original-in'. Defaults to false.",
    false
  )
  .description(
    "Deobfuscates files or directories that were previously obfuscated."
  )
  .action(async (options) => {
    const log = logger.for("deobfuscate-command");
    const {
      secret,
      root,
      target,
      targets,
      removeOriginal,
      removeOriginalIn,
      keepOriginal,
    } = options;

    if (!secret) {
      log.error("Error: --secret is required for deobfuscation.");
      process.exit(1);
    }

    let effectiveRemoveOriginal = removeOriginal;
    if (keepOriginal) {
      effectiveRemoveOriginal = false;
    }

    const removeOriginalInArray = removeOriginalIn
      ? removeOriginalIn.split(",")
      : [];

    const resolvedTargets: string[] = [];
    if (target) {
      resolvedTargets.push(target);
    }
    if (targets) {
      resolvedTargets.push(...targets.split(","));
    }

    if (resolvedTargets.length === 0) {
      // Replicate `obfuscate-prompts.cjs` logic to find asset dirs,
      // but here we expect .enc files within them
      const searchRoots = [
        path.join(root, "lib"),
        path.join(root, "dist"),
        path.join(root, "src"),
      ].filter((p) => fs.existsSync(p));
      for (const searchRoot of searchRoots) {
        resolvedTargets.push(...findAssetDirs(searchRoot));
      }
    }

    const existingTargets = Array.from(
      new Set(resolvedTargets.filter((t) => fs.existsSync(t)))
    );

    if (existingTargets.length === 0) {
      log.error(
        `No valid target files or directories found for deobfuscation. Searched in: ${resolvedTargets.join(", ")}`
      );
      process.exit(1);
    }

    log.info(`Deobfuscating files under: ${existingTargets.join(", ")}`);
    try {
      const processedCount = await processTargets(
        existingTargets,
        secret,
        "deobfuscate",
        effectiveRemoveOriginal,
        removeOriginalInArray,
        log
      );
      log.info(`Successfully deobfuscated ${processedCount} file(s).`);
    } catch {
      process.exit(1);
    }
  });
