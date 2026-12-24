#!/usr/bin/env node
// Entry point for the `governance-mcp` command.
import { main } from "./index.js";
import { redact } from "../core/report/redact.js";

main()
  .then((code) => { if (code >= 0) process.exitCode = code; })
  .catch((e) => { process.stderr.write(redact(`Error: ${(e as Error).message}\n`)); process.exitCode = 2; });
