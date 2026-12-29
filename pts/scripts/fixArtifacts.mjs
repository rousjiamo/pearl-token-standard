import { readFileSync, writeFileSync } from "fs";
import { join } from "path";
import { cwd } from "process";

const esmPath = join(cwd(), "dist", "esm", "artifact.js");

const esmArifact = readFileSync(esmPath).toString();

// Bare-Node ESM refuses JSON modules without an import attribute
// (ERR_IMPORT_ATTRIBUTE_MISSING, Node >= 20.10) and tsc leaves these
// imports as-is under `module: esnext` — the attribute cannot live in
// src because the CJS build (module: CommonJS) rejects the syntax
// (TS2823). So it is stamped here, on the ESM leg only. CJS requires
// no attribute.
writeFileSync(
  esmPath,
  esmArifact
    .split("\n")
    .map((line) =>
      line
        // lookbehind keeps the rewrite idempotent: a line already
        // pointing at ../../artifacts is left alone, so re-running
        // the script on a fixed-up dist cannot walk the path deeper
        .replace(/(?<!\.\.\/)\.\.\/artifacts/, "../../artifacts")
        .replace(
          /^(import .* from '[^']*\.json')(;?)$/,
          "$1 with { type: 'json' }$2"
        )
    )
    .join("\n")
);

const cjsPath = join(cwd(), "dist", "cjs", "artifact.cjs");

const cjsArifact = readFileSync(cjsPath).toString();

writeFileSync(
  cjsPath,
  cjsArifact
    .split("\n")
    .map((line) =>
      line.replace(/(?<!\.\.\/)\.\.\/artifacts/, "../../artifacts")
    )
    .join("\n")
);

console.log("fixArifacts success.");
