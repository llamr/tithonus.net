// Independent check of both signatures on the pulse. Uses nothing from the Worker: Node's own Ed25519,
// SHA-256, and a separate ML-DSA-87 library (pinned in package.json). It only reads; it writes nothing to the map.
//
//   node check-sig2.mjs                                         checks https://tithonus.net
//   node check-sig2.mjs http://localhost:8788
//   node check-sig2.mjs https://tithonus.net <key 2 fingerprint>   also fails if key 2 is not the one you expect
//
// Exit code 0 = every check passed. 1 = at least one failed (each is listed).
import { createPublicKey, verify, createHash } from "node:crypto";

let ml;
try {
  ml = (await import("@noble/post-quantum/ml-dsa.js")).ml_dsa87;
} catch (_) {
  console.error("One thing is missing. Run this, then run check-sig2.mjs again:\n\n  npm install\n");
  process.exit(1);
}

const origin = (process.argv[2] || "https://tithonus.net").replace(/\/+$/, "");
const pin = (process.argv[3] || "").toLowerCase();
const sha256 = (u) => createHash("sha256").update(u).digest("hex");
const problems = [];
const passed = [];
const check = (ok, what) => (ok ? passed : problems).push(what);
const get = async (path) => (await fetch(origin + path, { headers: { "user-agent": "tithonus-check-sig2" } })).text();

const keys = JSON.parse(await get("/keys"));
const k2 = keys.key2;
check(typeof keys.key === "string" && keys.key.length === 43, "/keys lists the map's key 1 (ed25519)");
const pub2 = k2 && k2.key ? new Uint8Array(Buffer.from(k2.key, "base64url")) : null;
check(!!pub2 && pub2.length === 2592 && k2.alg === "ML-DSA-87", "/keys lists key 2 (ml-dsa-87, 2592-byte public key)");
const fp = pub2 ? sha256(pub2) : null;
check(!!fp && fp === k2.sha256, "key 2 fingerprint on /keys equals sha256 of its public key");
if (pin) check(fp === pin, `key 2 fingerprint equals the one you expect (${pin.slice(0, 12)}...)`);
check(/^[0-9a-f]{64}$/.test(keys.spare_sha256 || ""), "/keys commits a spare for key 2 by hash");
check(/^[0-9a-f]{64}$/.test(keys.successor_sha256 || ""), "/keys still commits the successor for key 1");
check(keys.operators_second_signature === true, "operator actions need a second signature");
if (!keys.key || !pub2) {
  console.log("PROBLEMS:\n- " + problems.join("\n- "));
  process.exit(1);
}

const pulse = (await get("/pulse")).trim().split("\n");
const iSig = pulse.length - 1;
const iSig2 = pulse.findIndex((l) => l.startsWith("sig2 "));
check(pulse[iSig].startsWith("sig ") && pulse[iSig] !== "sig none", "/pulse ends with a sig line");
const pub1 = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: keys.key }, format: "jwk" });
check(verify(null, Buffer.from(pulse.slice(0, iSig).join("\n")), pub1, Buffer.from(pulse[iSig].split(" ")[2] || "", "base64url")), "/pulse: sig verifies with key 1 (ed25519), over every line above it");
check(iSig2 === iSig - 1, "/pulse: sig2 sits straight above sig, so sig covers it");
if (iSig2 > 0) {
  const body = new Uint8Array(Buffer.from(pulse.slice(0, iSig2).join("\n")));
  const sig2 = new Uint8Array(Buffer.from(pulse[iSig2].split(" ")[2] || "", "base64url"));
  let ok = false;
  try { ok = sig2.length === 4627 && ml.verify(sig2, body, pub2); } catch (_) {}
  check(ok, "/pulse: sig2 verifies with key 2 (ml-dsa-87)");
  const changed = new Uint8Array(body);
  changed[changed.length - 1] ^= 1;
  let fooled = true;
  try { fooled = ml.verify(sig2, changed, pub2); } catch (_) { fooled = false; }
  check(!fooled, "/pulse: sig2 fails on a changed pulse");
  check(pulse.includes(`key2 ${k2.kid} ml-dsa-87 sha256 ${fp}`), "/pulse: the signed lines name key 2 by fingerprint");
}

for (const p of passed) console.log("pass  " + p);
if (problems.length) {
  console.log("\nPROBLEMS:\n- " + problems.join("\n- "));
  process.exit(1);
}
console.log(`\nok: ${passed.length} checks passed at ${origin}\nkey 2 fingerprint ${fp}`);
