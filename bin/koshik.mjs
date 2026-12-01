#!/usr/bin/env node
import { register } from "node:module";

register(new URL("./ts-loader.mjs", import.meta.url));

const { runKoshikCli } = await import("../src/cli/index.ts");
const exitCode = await runKoshikCli(process.argv.slice(2));
if (exitCode !== 0) {
  process.exitCode = exitCode;
}
