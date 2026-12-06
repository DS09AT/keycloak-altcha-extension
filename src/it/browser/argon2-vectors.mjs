// SPDX-License-Identifier: Apache-2.0
// Writes the Argon2id reference vectors that pin the server's Bouncy Castle derivation to hash-wasm,
// the Argon2 implementation inside the ALTCHA widget's argon2id worker. The parameters are mapped
// exactly as the widget maps them. Regenerate after a change of the widget's hash-wasm version:
//   npm ci --ignore-scripts --prefix src/it/browser
//   node src/it/browser/argon2-vectors.mjs > src/test/resources/argon2id-vectors.json
import { createRequire } from "node:module";
import { argon2id } from "hash-wasm";

const version = createRequire(import.meta.url)("hash-wasm/package.json").version;
const hex = (bytes) => Buffer.from(bytes).toString("hex");

// ALTCHA's password: the nonce followed by the counter as a big-endian unsigned 32-bit integer.
function password(nonce, counter) {
  const bytes = new Uint8Array(nonce.length + 4);
  bytes.set(nonce);
  new DataView(bytes.buffer).setUint32(nonce.length, counter);
  return bytes;
}

const cases = [
  { memoryCost: 8192, cost: 1, parallelism: 1, counter: 0 },
  { memoryCost: 19456, cost: 2, parallelism: 1, counter: 7 },
  { memoryCost: 16384, cost: 2, parallelism: 2, counter: 20 },
  { memoryCost: 8192, cost: 3, parallelism: 4, counter: 200 },
];

const vectors = [];
for (const [index, item] of cases.entries()) {
  const nonce = Uint8Array.from({ length: 16 }, (_, i) => (i * 17 + index) & 0xff);
  const salt = Uint8Array.from({ length: 16 }, (_, i) => (i * 29 + 3 * index + 1) & 0xff);
  const derivedKey = await argon2id({
    password: password(nonce, item.counter), salt, parallelism: item.parallelism, iterations: item.cost,
    memorySize: item.memoryCost, hashLength: 32, outputType: "binary",
  });
  vectors.push({ ...item, nonce: hex(nonce), salt: hex(salt), derived: hex(derivedKey) });
}

console.log(JSON.stringify({ generator: "src/it/browser/argon2-vectors.mjs", hashWasm: version, vectors }, null, 2));
