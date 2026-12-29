import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import {
  chmodSync,
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  writeFileSync,
  renameSync,
  rmSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
export const INTEGRITY = JSON.parse(
  readFileSync(new URL("./toolchain-integrity.json", import.meta.url), "utf8"),
);

export function compilerArtifact(
  platform = process.platform,
  architecture = process.arch,
) {
  const name =
    platform === "darwin"
      ? "macOS-x86_64"
      : platform === "linux" && architecture === "x64"
        ? "Linux-x86_64"
        : platform === "linux" && architecture === "arm64"
          ? "Linux-aarch64"
          : platform === "win32" && architecture === "x64"
            ? "Windows-AMD64.exe"
            : undefined;
  if (!name)
    throw new Error(
      `scryptc: unsupported platform ${platform}/${architecture}`,
    );
  const sha256 = INTEGRITY.scryptc.artifacts[name];
  return {
    name,
    sha256,
    url: `https://github.com/sCrypt-Inc/compiler_dist/releases/download/${
      INTEGRITY.scryptc.release
    }/scryptc-${INTEGRITY.scryptc.version.split("+")[0]}-${name}`,
  };
}

export function defaultCompilerPath() {
  const artifact = compilerArtifact();
  return (
    process.env.SCRYPTC ||
    join(
      homedir(),
      ".scryptc",
      artifact.name.endsWith(".exe") ? "scryptc.exe" : "scryptc",
    )
  );
}

export function normalizeRelativePath(path) {
  return path.replaceAll("\\", "/");
}

export function hashPackageTree(root) {
  const hash = createHash("sha256");
  function walk(current) {
    for (const name of readdirSync(current).sort()) {
      if (name === ".git") continue;
      const path = join(current, name);
      const stat = lstatSync(path);
      const rel = normalizeRelativePath(path.slice(root.length + 1));
      if (stat.isDirectory()) {
        walk(path);
      } else if (stat.isSymbolicLink()) {
        hash.update(rel);
        hash.update("\0");
        hash.update(readlinkSync(path));
        hash.update("\0");
      } else if (stat.isFile()) {
        hash.update(rel);
        hash.update("\0");
        hash.update(readFileSync(path));
        hash.update("\0");
      } else {
        throw new Error(`CLI package contains a non-regular file: ${path}`);
      }
    }
  }
  walk(root);
  return hash.digest("hex");
}

export function isolatedCliRoot(root = ROOT) {
  return join(root, ".pearlswap-cli");
}

export function verifyCli({
  root = ROOT,
  packageRoot = isolatedCliRoot(root),
  packageSha256 = INTEGRITY.cli.packageSha256,
} = {}) {
  const expected = INTEGRITY.cli;
  const lock = JSON.parse(
    readFileSync(join(root, "package-lock.json"), "utf8"),
  );
  const entry = lock.packages?.["node_modules/@scrypt-inc/cli-btc"];
  for (const key of ["version", "resolved", "integrity"]) {
    if (entry?.[key] !== expected[key]) {
      throw new Error(
        `CLI lock ${key}: expected ${expected[key]}, got ${entry?.[key]}`,
      );
    }
  }
  // In the pts repo the sdk workspace pins the CLI; downstream consumers
  // pin it in their own package and verify it with their own lock check.
  const workspace = lock.packages?.["pts"];
  if (workspace !== undefined && workspace?.devDependencies?.[expected.name] !== expected.version) {
    throw new Error(
      `pts must directly pin ${expected.name}@${expected.version}`,
    );
  }
  const packageDir = join(packageRoot, "node_modules", expected.name);
  const packagePath = join(packageDir, "package.json");
  const pkg = JSON.parse(readFileSync(packagePath, "utf8"));
  if (pkg.version !== expected.version) {
    throw new Error(
      `CLI installed version: expected ${expected.version}, got ${pkg.version}`,
    );
  }
  const bin = join(packageDir, "bin", "main.js");
  if (!existsSync(bin)) throw new Error(`CLI entry missing: ${bin}`);
  const actualPackageSha256 = hashPackageTree(packageRoot);
  if (actualPackageSha256 !== packageSha256) {
    throw new Error(
      `CLI package content sha256 mismatch: expected ${packageSha256}, got ${actualPackageSha256}`,
    );
  }
  const requireFromBin = createRequire(bin);
  const moduleRoot = normalizeRelativePath(realpathSync(join(packageRoot, "node_modules"))) + "/";
  for (const specifier of ["@scrypt-inc/scrypt-ts-transpiler-btc", "nest-commander"]) {
    const resolved = normalizeRelativePath(realpathSync(requireFromBin.resolve(specifier)));
    if (!resolved.startsWith(moduleRoot)) {
      throw new Error(`CLI dependency escapes the isolated install: ${specifier} -> ${resolved}`);
    }
  }
  return {
    bin,
    version: pkg.version,
    integrity: entry.integrity,
    packageSha256: actualPackageSha256,
    packageRoot,
  };
}

export function ensureCli({
  root = ROOT,
  installTimeoutMs = 120_000,
  patchTimeoutMs = 60_000,
} = {}) {
  const packageRoot = isolatedCliRoot(root);
  const bin = join(packageRoot, "node_modules", INTEGRITY.cli.name, "bin", "main.js");
  if (!existsSync(bin)) {
    rmSync(packageRoot, { recursive: true, force: true });
    mkdirSync(packageRoot, { recursive: true });
    try {
      writeFileSync(
        join(packageRoot, "package.json"),
        JSON.stringify({ private: true, dependencies: { [INTEGRITY.cli.name]: INTEGRITY.cli.version } }),
      );
      writeFileSync(
        join(packageRoot, "package-lock.json"),
        readFileSync(new URL("./toolchain-package-lock.json", import.meta.url)),
      );
      execFileSync("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], {
        cwd: packageRoot,
        stdio: "inherit",
        timeout: installTimeoutMs,
        killSignal: "SIGKILL",
      });
      verifyCli({
        root,
        packageRoot,
        packageSha256: INTEGRITY.cli.installSha256,
      });
      const requireFromBin = createRequire(bin);
      const tsPatchBin = realpathSync(requireFromBin.resolve("ts-patch/bin/ts-patch.js"));
      const moduleRoot = realpathSync(join(packageRoot, "node_modules")) + "/";
      if (!normalizeRelativePath(tsPatchBin).startsWith(normalizeRelativePath(moduleRoot))) {
        throw new Error(`ts-patch escapes the isolated install: ${tsPatchBin}`);
      }
      execFileSync(process.execPath, [tsPatchBin, "install", "-s"], {
        cwd: packageRoot,
        stdio: "inherit",
        timeout: patchTimeoutMs,
        killSignal: "SIGKILL",
      });
      verifyCli({ root, packageRoot });
    } catch (error) {
      rmSync(packageRoot, { recursive: true, force: true });
      throw error;
    }
  }
  return verifyCli({ root, packageRoot });
}

/**
 * @param {{ filePath?: string, artifact?: { name: string, sha256: string, url: string }, timeoutMs?: number }} opts
 */
export function verifyScryptc({
  filePath,
  artifact = compilerArtifact(),
  timeoutMs = 10_000,
} = {}) {
  if (!filePath || !existsSync(filePath))
    throw new Error(`scryptc missing: ${filePath}`);
  const actual = createHash("sha256")
    .update(readFileSync(filePath))
    .digest("hex");
  if (actual !== artifact.sha256) {
    throw new Error(
      `scryptc sha256 mismatch for ${artifact.name}: expected ${artifact.sha256}, got ${actual}`,
    );
  }
  const result = spawnSync(filePath, ["version"], {
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
  });
  const output = `${result.stdout || ""}${result.stderr || ""}`;
  if (result.status !== 0 || !output.includes(INTEGRITY.scryptc.version)) {
    throw new Error(
      `scryptc version check failed for ${filePath}: ${
        result.error?.message || output || `exit ${result.status}`
      }`,
    );
  }
  return filePath;
}

export async function ensureScryptc({
  filePath = defaultCompilerPath(),
  artifact = compilerArtifact(),
  timeoutMs = 30_000,
} = {}) {
  if (existsSync(filePath)) return verifyScryptc({ filePath, artifact });
  mkdirSync(dirname(filePath), { recursive: true });
  const temporaryDir = mkdtempSync(join(tmpdir(), "scryptc-"));
  const temporary = join(temporaryDir, artifact.name);
  try {
    const response = await fetch(artifact.url, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok || !response.body)
      throw new Error(
        `scryptc download failed: HTTP ${response.status} ${artifact.url}`,
      );
    await pipeline(
      Readable.fromWeb(response.body),
      createWriteStream(temporary),
    );
    chmodSync(temporary, 0o755);
    verifyScryptc({ filePath: temporary, artifact });
    renameSync(temporary, filePath);
  } finally {
    rmSync(temporaryDir, { recursive: true, force: true });
  }
  return verifyScryptc({ filePath, artifact });
}

export async function verifyToolchain({
  root = ROOT,
  filePath = defaultCompilerPath(),
} = {}) {
  const cli = ensureCli({ root });
  const scryptc = await ensureScryptc({ filePath });
  return { cli, scryptc };
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  try {
    const { cli, scryptc } = await verifyToolchain();
    console.log(
      `toolchain ok: ${INTEGRITY.cli.name}@${cli.version} (${cli.integrity}); scryptc ${INTEGRITY.scryptc.version} (${scryptc})`,
    );
  } catch (error) {
    console.error(
      `toolchain refused: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
    process.exit(1);
  }
}
