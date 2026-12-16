// The Node side of the address parity table: `relay/src/address.mjs` must give
// the same answer as `posthouse` does for every destination in the shared table.
//
//   node test/parity.mjs            # after (cd ../relay && npm ci)

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { blockReason } from "../../relay/src/address.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const table = JSON.parse(fs.readFileSync(path.join(HERE, "address-table.json"), "utf8"));

let checked = 0;
for (const { address, blocked } of table.cases) {
  assert.equal(blockReason(address), blocked, `destination ${JSON.stringify(address)}`);
  checked += 1;
}

console.log(`ok  ${checked} destinations judged the same by relay/src/address.mjs`);
