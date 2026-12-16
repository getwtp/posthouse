// The Node reference relay is the contract's, and it lives in getwtp/wayfarer.
//
// A checkout of this repository alone has no reference relay. `WTP_RELAY_DIR`
// names a `wayfarer/relay` directory; without it the fallback is the sibling
// checkout the CI job makes (`../wayfarer/relay`). The same mechanism
// `getwtp/http` uses to find the relay, pointed the other way.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

export function relayDir() {
  const candidates = process.env.WTP_RELAY_DIR
    ? [process.env.WTP_RELAY_DIR]
    : [path.join(ROOT, "..", "relay"), path.join(ROOT, "..", "wayfarer", "relay")];
  const found = candidates.find((dir) => fs.existsSync(path.join(dir, "src", "protocol.mjs")));
  if (!found) {
    throw new Error(
      `no reference relay: set WTP_RELAY_DIR to getwtp/wayfarer's relay/ ` +
        `(looked in ${candidates.join(", ")})`,
    );
  }
  return found;
}

export const RELAY_DIR = relayDir();

const load = (relative) => import(pathToFileURL(path.join(RELAY_DIR, relative)).href);

export const P = await load("src/protocol.mjs");
export const { TestClient, startRelay } = await load("test/client.mjs");
export const { createRelay } = await load("src/relay.mjs");
