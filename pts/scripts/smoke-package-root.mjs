// Post-build bare-Node package-root smoke for the ESM
// closure): proves BOTH legs of the exports map load in plain `node`
// subprocesses — no NODE_OPTIONS, no loader flags, no bundler — from a
// temp consumer that resolves the package the way a real one would
// (node_modules symlink + exports-map resolution). Guards the JSON
// import-attribute stamp (scripts/fixArtifacts.mjs): without the
// `with { type: 'json' }` rewrite, the ESM leg dies on bare Node
// >= 20.10 with ERR_IMPORT_ATTRIBUTE_MISSING (Node 22) /
// ERR_IMPORT_ASSERTION_TYPE_MISSING (Node 20) — everything still green
// under vitest/bundlers, dead for every plain consumer.

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG = "pts";
const root = resolve(fileURLToPath(new URL(".", import.meta.url)), "..");

// the two legs the exports map promises — build first, or the smoke
// refuses to pass (a missing dist is a fail, not a skip)
for (const leg of [
  join("dist", "esm", "index.js"),
  join("dist", "cjs", "index.cjs"),
]) {
  if (!existsSync(join(root, leg))) {
    console.error(
      `smoke-package-root: ${leg} missing — run \`npm run build\` first`
    );
    process.exit(1);
  }
}

// a throwaway consumer: node_modules/<pkg> symlink → this repo, so the
// child resolves the package through the real exports map, not by path
const consumer = mkdtempSync(join(tmpdir(), `${PKG}-smoke-`));
try {
  const mods = join(consumer, "node_modules");
  mkdirSync(mods);
  symlinkSync(root, join(mods, PKG), "dir");

  // BARE node: NODE_OPTIONS/NODE_PATH stripped — the regression this
  // smoke pins only shows in an unconfigured process
  function run(label, args) {
    const env = { ...process.env };
    delete env.NODE_OPTIONS;
    delete env.NODE_PATH;
    const r = spawnSync(process.execPath, args, {
      cwd: consumer,
      env,
      encoding: "utf8",
    });
    if (r.status !== 0) {
      console.error(
        `smoke-package-root: ${label} leg FAILED (exit ${r.status})`
      );
      if (r.stderr) process.stderr.write(r.stderr);
      process.exit(1);
    }
    const m = /^root-ok (\d+)$/.exec(r.stdout.trim().split("\n").pop() ?? "");
    if (!m) {
      console.error(
        `smoke-package-root: ${label} leg produced no marker: ${r.stdout}`
      );
      process.exit(1);
    }
    return Number(m[1]);
  }

  // --input-type=module: the temp cwd has no package.json, so -e
  // defaults to CommonJS — the ESM leg must eval as a real module
  // (that is the failing consumer shape on bare Node)
  const esm = run("ESM(import)", [
    "--input-type=module",
    "-e",
    `const m = await import('${PKG}'); console.log('root-ok', Object.keys(m).length)`,
  ]);
  const cjs = run("CJS(require)", [
    "-e",
    `const m = require('${PKG}'); console.log('root-ok', Object.keys(m).length)`,
  ]);
  if (esm === 0 || cjs === 0 || esm !== cjs) {
    console.error(
      `smoke-package-root: legs disagree or empty — esm=${esm} cjs=${cjs} ` +
        `(the exports map must serve the same root surface both ways)`
    );
    process.exit(1);
  }
  console.log(
    `smoke-package-root: PASS — bare-Node root import (ESM) = require (CJS) = ${esm} exports`
  );
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
