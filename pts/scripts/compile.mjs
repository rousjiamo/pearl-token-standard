import { spawn } from "node:child_process";
import { verifyToolchain } from "./toolchain.mjs";

try {
  const { cli, scryptc } = await verifyToolchain();
  const child = spawn(
    process.execPath,
    [cli.bin, "compile", ...process.argv.slice(2)],
    {
      stdio: "inherit",
      env: { ...process.env, SCRYPTC: scryptc },
    },
  );
  child.on("error", (error) => {
    console.error(`CLI compile failed to start: ${error.message}`);
    process.exitCode = 1;
  });
  child.on("exit", (code, signal) => {
    process.exitCode = code ?? (signal ? 1 : 0);
  });
} catch (error) {
  console.error(
    `toolchain refused: ${
      error instanceof Error ? error.message : String(error)
    }`,
  );
  process.exit(1);
}
