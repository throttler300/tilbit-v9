// Revocation witness for Tilbit v9 portable shares. PREPARED, NOT DEPLOYED.
//
// Same protocol as the local stand-in (src/tilbit_v9/revocation_witness.py):
//   GET  /v1/revocation?service=&grant_id=&channel=&nonce=
//        -> owner-signed fresh answer {format, service_id, channel_id, grant_id, nonce, revoked,
//           answered_at_us, status_signing_public_key_b64, witness: true, signature_b64}
//   POST /v1/witness/key | /v1/witness/register | /v1/witness/revoke
//
// Difference from the local stand-in: the local witness accepts writes only from the owner host's
// loopback. A public Worker has no loopback, so every write must carry an Ed25519 signature by the
// service's owner status-signing key over
//   "tilbit-v9-revocation-witness-write-v1|" + JCS(body without signature_b64)
// and a fresh nonce (replays are refused). Key deposit is self-signed by the key being deposited;
// the first key deposited for a service id wins and is never replaced.
// Revocation is sticky: no operation sets a channel back to active or deletes a channel.
//
// State lives in one SQLite-backed Durable Object (strong consistency, durable), so a reader
// anywhere gets the current answer and nobody holding the published files can rewrite it.

const LIVE_FORMAT = "tilbit-v9-portable-live-revocation-v1";
const LIVE_SIG_CONTEXT = "tilbit-v9-portable-live-revocation-v1|";
const WRITE_SIG_CONTEXT = "tilbit-v9-revocation-witness-write-v1|";
const ID_RE = /^[0-9a-f]{32}$/;
const HEX_RE = /^[0-9a-f]{16,128}$/;
const PKCS8_PREFIX = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

const enc = new TextEncoder();

function jcs(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
}
function b64e(buf) {
  const b = new Uint8Array(buf); let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}
function b64d(s) {
  const raw = atob(s); const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
async function importSeed(seed) {
  const pkcs8 = new Uint8Array(PKCS8_PREFIX.length + 32);
  pkcs8.set(PKCS8_PREFIX); pkcs8.set(seed, PKCS8_PREFIX.length);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
}
async function publicRaw(priv) {
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  const x = jwk.x.replace(/-/g, "+").replace(/_/g, "/");
  return b64d(x + "=".repeat((4 - (x.length % 4)) % 4));
}
async function verifyWithPub(pub, sig, msg) {
  const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
}
function reply(obj, status = 200) {
  return new Response(JSON.stringify(obj) + "\n", {
    status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}


// ---- Witness decrypt for split-key exports (same behavior as revocation_witness.py _witness_open) ----
// The reader asks the witness to decrypt. The key mask never leaves the witness. The caller must present the
// masked grant KEK (only the grantee private key can unwrap it); its SHA-256 must match the hash stored at
// register. After revoke the channel is refused. Records come back encrypted to an X25519 key the reader picks.
const OPEN_FORMAT = "tilbit-v9-witness-open-v1";
const OPEN_SIG_CONTEXT = "tilbit-v9-witness-open-v1|";
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

function concatBytes(parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function hexBytes(h) {
  if (typeof h !== "string" || h.length % 2 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}
function hexOf(b) { return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""); }
function uuid16(u) { return hexBytes(String(u).replace(/-/g, "")); }
function u32be(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, false); return b; }
function i64be(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, BigInt(n), false); return b; }
function lp(s) { const b = te.encode(String(s)); return concatBytes([u32be(b.length), b]); }
function optI64(v) { return v === null || v === undefined ? new Uint8Array([0]) : concatBytes([new Uint8Array([1]), i64be(v)]); }
function timingSafeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function aesGcmDecrypt(keyBytes, nonce, ct, aad) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, k, ct));
}

// Minimal CBOR reader for the row format: map, text, byte string, small ints, null, arrays, floats.
function cborDecode(buf) {
  let i = 0;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  function len(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return buf[i++];
    if (ai === 25) { const v = dv.getUint16(i); i += 2; return v; }
    if (ai === 26) { const v = dv.getUint32(i); i += 4; return v; }
    if (ai === 27) { const v = Number(dv.getBigUint64(i)); i += 8; return v; }
    throw new Error("cbor length");
  }
  function half(h) {
    const s = (h & 0x8000) ? -1 : 1, e = (h >> 10) & 0x1f, f = h & 0x3ff;
    if (e === 0) return s * Math.pow(2, -14) * (f / 1024);
    if (e === 31) return f ? NaN : s * Infinity;
    return s * Math.pow(2, e - 15) * (1 + f / 1024);
  }
  function item() {
    const ib = buf[i++], mt = ib >> 5, ai = ib & 0x1f;
    if (mt === 7) {
      if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null; if (ai === 23) return undefined;
      if (ai === 25) { const v = half(dv.getUint16(i)); i += 2; return v; }
      if (ai === 26) { const v = dv.getFloat32(i); i += 4; return v; }
      if (ai === 27) { const v = dv.getFloat64(i); i += 8; return v; }
      throw new Error("cbor simple");
    }
    const n = len(ai);
    if (mt === 0) return n;
    if (mt === 1) return -1 - n;
    if (mt === 2) { const v = buf.slice(i, i + n); i += n; return v; }
    if (mt === 3) { const v = td.decode(buf.slice(i, i + n)); i += n; return v; }
    if (mt === 4) { const a = []; for (let k = 0; k < n; k++) a.push(item()); return a; }
    if (mt === 5) { const m = {}; for (let k = 0; k < n; k++) { const key = item(); m[key] = item(); } return m; }
    throw new Error("cbor tag");
  }
  return item();
}

// ISO WKB 2D/3D point -> [lon, lat, hasZ, z]
function wkbPoint(b) {
  if (!(b instanceof Uint8Array) || b.length < 21) throw new Error("bad geometry");
  const le = b[0] === 1;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let t = dv.getUint32(1, le);
  let hasZ = false, o = 5;
  if (t >= 3000) { hasZ = true; t -= 3000; } else if (t >= 2000) { t -= 2000; } else if (t >= 1000) { hasZ = true; t -= 1000; }
  if (t !== 1) throw new Error("not a point");
  const lon = dv.getFloat64(o, le), lat = dv.getFloat64(o + 8, le);
  const z = hasZ ? dv.getFloat64(o + 16, le) : 0.0;
  return [lon, lat, hasZ, z];
}

const GRS80_A = 6378137.0;
const GRS80_F = 1.0 / 298.257222101;
const GRS80_E2 = 2.0 * GRS80_F - GRS80_F * GRS80_F;
function geodeticToEcef(lon, lat, h) {
  const phi = lat * Math.PI / 180, lam = lon * Math.PI / 180;
  const sp = Math.sin(phi), cp = Math.cos(phi);
  const n = GRS80_A / Math.sqrt(1.0 - GRS80_E2 * sp * sp);
  return [(n + h) * cp * Math.cos(lam), (n + h) * cp * Math.sin(lam), (n * (1.0 - GRS80_E2) + h) * sp];
}
function roundHalfEven(x) {
  const f = Math.floor(x), d = x - f;
  if (d > 0.5) return f + 1;
  if (d < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}
function morton114(x, y, z) {
  const q = [x, y, z].map((c) => {
    if (!Number.isFinite(c) || c < -1e7 || c > 1e7) throw new Error("ecef range");
    const v = roundHalfEven((c + 1e7) * 1e4);
    if (v < 0 || v > 200000000000) throw new Error("ecef quant");
    return BigInt(v);
  });
  let m = 0n;
  for (let b = 37n; b >= 0n; b--) m = (m << 3n) | (((q[0] >> b) & 1n) << 2n) | (((q[1] >> b) & 1n) << 1n) | ((q[2] >> b) & 1n);
  const val = m << 1n;
  const alpha = "0123456789abcdefghijklmnopqrstuv";
  let out = "";
  for (let k = 0; k < 23; k++) out += alpha[Number((val >> BigInt(5 * (22 - k))) & 31n)];
  return out;
}

async function unwrapDek(kek, env_, rec) {
  if (!env_ || typeof env_ !== "object") throw new Error("DEK_ENVELOPE_MISMATCH");
  if (env_.dataset_id !== rec.dataset_id || env_.dek_id !== rec.dek_id || env_.purpose !== "parquet_file" || env_.write_fence_gen !== 0) {
    throw new Error("DEK_ENVELOPE_MISMATCH");
  }
  const ctx = jcs({ dataset_id: rec.dataset_id, dek_id: rec.dek_id, purpose: "parquet_file", write_fence_gen: "0", file_id: rec.file_id });
  const ctxB = te.encode(ctx);
  const h = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", ctxB)));
  if (h !== env_.aad_sha256) throw new Error("DEK_AAD_MISMATCH");
  const raw = b64d(env_.wrapped_dek_b64);
  return aesGcmDecrypt(kek, raw.slice(0, 12), raw.slice(12), ctxB);
}

async function decryptRecord(rec, dek) {
  const prefix = hexBytes(rec.file_nonce_prefix_hex);
  if (prefix.length !== 8) throw new Error("INVALID_NONCE_PREFIX");
  const ri = Number(rec.row_index);
  const commit = hexBytes(rec.record_commitment_hex);
  if (commit.length !== 32) throw new Error("INVALID_COMMITMENT");
  const aad = concatBytes([
    te.encode("TILBIT9A"), uuid16(rec.dek_id), prefix, u32be(ri),
    lp(rec.file_id), lp(rec.dataset_id), lp(rec.record_id), lp(rec.owner_id), lp(rec.data_class),
    lp(rec.visibility), lp(rec.privacy_tier), i64be(rec.observed_at_us), lp(rec.source_crs),
    optI64(rec.coord_epoch_microyr), lp(rec.vertical_datum), lp(rec.transform_pipeline_id), commit,
  ]);
  const nonce = concatBytes([prefix, u32be(ri)]);
  let plain;
  try { plain = await aesGcmDecrypt(dek, nonce, b64d(rec.ciphertext_b64), aad); }
  catch { throw new Error("RECORD_AUTH_FAILED: ciphertext or metadata was modified"); }
  const row = cborDecode(plain);
  const keys = row && typeof row === "object" ? Object.keys(row).sort().join(",") : "";
  if (keys !== "cg,cid,p,s,sg") throw new Error("INVALID_ROW_CBOR");
  const [lon, lat, hasZ, hz] = wkbPoint(row.cg instanceof Uint8Array ? row.cg : Uint8Array.from(row.cg));
  const h = hasZ ? hz : 0.0;
  const [x, y, z] = geodeticToEcef(lon, lat, h);
  return {
    record_id: rec.record_id, dataset_id: rec.dataset_id, data_class: rec.data_class,
    lon_deg: lon, lat_deg: lat, h_m: hasZ ? hz : null,
    x_ecef_m: x, y_ecef_m: y, z_ecef_m: z, morton_114: morton114(x, y, z),
    crs: "ITRF2020", properties: JSON.parse(row.p), observed_at_us: rec.observed_at_us,
  };
}

export class RevocationWitness {
  constructor(state) {
    this.state = state;
    this.sql = state.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS services (sid TEXT PRIMARY KEY, seed BLOB NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS channels (sid TEXT NOT NULL, chan TEXT NOT NULL, grant_id TEXT NOT NULL, revoked INTEGER NOT NULL, revoked_at_us INTEGER, PRIMARY KEY (sid, chan))");
    this.sql.exec("CREATE TABLE IF NOT EXISTS nonces (sid TEXT NOT NULL, nonce TEXT NOT NULL, seen_us INTEGER NOT NULL, PRIMARY KEY (sid, nonce))");
    // Sticky revocation: one row per revoked channel, never updated or deleted by any operation.
    // A channel listed here is revoked even if its channels row was rewritten to active.
    this.sql.exec("CREATE TABLE IF NOT EXISTS revoked_sticky (sid TEXT NOT NULL, chan TEXT NOT NULL, grant_id TEXT NOT NULL, revoked_at_us INTEGER, PRIMARY KEY (sid, chan))");
    // Split key: the per-export key mask, used only inside witness decrypt and deleted on revoke. Never released.
    this.sql.exec("CREATE TABLE IF NOT EXISTS key_masks (sid TEXT NOT NULL, chan TEXT NOT NULL, mask TEXT NOT NULL, PRIMARY KEY (sid, chan))");
    // SHA-256 of the masked grant KEK for the export; the caller must present a masked KEK with this hash.
    this.sql.exec("CREATE TABLE IF NOT EXISTS masked_keks (sid TEXT NOT NULL, chan TEXT NOT NULL, mkek TEXT NOT NULL, PRIMARY KEY (sid, chan))");
    // Backfill: channels already revoked before this table existed.
    this.sql.exec("INSERT OR IGNORE INTO revoked_sticky (sid, chan, grant_id, revoked_at_us) SELECT sid, chan, grant_id, revoked_at_us FROM channels WHERE revoked != 0");
  }

  seedOf(sid) {
    const rows = this.sql.exec("SELECT seed FROM services WHERE sid = ?", sid).toArray();
    return rows.length ? new Uint8Array(rows[0].seed) : null;
  }

  seenNonce(sid, nonce) {
    const rows = this.sql.exec("SELECT 1 FROM nonces WHERE sid = ? AND nonce = ?", sid, nonce).toArray();
    if (rows.length) return true;
    this.sql.exec("INSERT INTO nonces (sid, nonce, seen_us) VALUES (?, ?, ?)", sid, nonce, Date.now() * 1000);
    return false;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" || request.method === "HEAD") {
      if (url.pathname === "/health") return reply({ witness: "tilbit-v9" });
      if (url.pathname !== "/v1/revocation") return reply({ error: "not found" }, 404);
      const q = url.searchParams;
      const sid = q.get("service") || "", grant = q.get("grant_id") || "";
      const chan = q.get("channel") || "", nonce = q.get("nonce") || "";
      if (!ID_RE.test(sid) || !ID_RE.test(chan) || !HEX_RE.test(nonce) || !grant || grant.length > 128) return reply({ error: "bad query" }, 400);
      const seed = this.seedOf(sid);
      const rows = this.sql.exec("SELECT grant_id, revoked FROM channels WHERE sid = ? AND chan = ?", sid, chan).toArray();
      const sticky = this.sql.exec("SELECT grant_id FROM revoked_sticky WHERE sid = ? AND chan = ?", sid, chan).toArray();
      if (!seed || (!rows.length && !sticky.length)) return reply({ error: "unknown channel" }, 404);
      const knownGrant = rows.length ? rows[0].grant_id : sticky[0].grant_id;
      if (knownGrant !== grant && !(sticky.length && sticky[0].grant_id === grant)) return reply({ error: "unknown channel" }, 404);
      const priv = await importSeed(seed);
      const body = {
        format: LIVE_FORMAT, service_id: sid, channel_id: chan, grant_id: grant, nonce,
        revoked: sticky.length > 0 || (rows.length > 0 && rows[0].revoked !== 0),
        answered_at_us: Date.now() * 1000,
        status_signing_public_key_b64: b64e(await publicRaw(priv)),
        witness: true,
      };
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, priv, enc.encode(LIVE_SIG_CONTEXT + jcs(body)));
      body.signature_b64 = b64e(sig);
      return reply(body);
    }
    if (request.method !== "POST") return reply({ error: "method not allowed" }, 405);
    let doc;
    try { doc = await request.json(); } catch { return reply({ error: "bad body" }, 400); }
    if (!doc || typeof doc !== "object") return reply({ error: "bad body" }, 400);
    const sid = String(doc.service_id || "");
    if (!ID_RE.test(sid)) return reply({ error: "bad service" }, 400);
    if (url.pathname === "/v1/witness/open") return this.witnessOpen(doc);
    const op = { "/v1/witness/key": "key", "/v1/witness/register": "register", "/v1/witness/revoke": "revoke" }[url.pathname];
    if (!op) return reply({ error: "not found" }, 404);
    if (doc.op !== op || typeof doc.nonce !== "string" || !HEX_RE.test(doc.nonce) || typeof doc.signature_b64 !== "string") {
      return reply({ error: "write must be signed by the owner service key" }, 403);
    }
    const unsigned = { ...doc }; delete unsigned.signature_b64;
    const msg = enc.encode(WRITE_SIG_CONTEXT + jcs(unsigned));
    let sig;
    try { sig = b64d(doc.signature_b64); } catch { return reply({ error: "bad signature" }, 403); }

    const seed = this.seedOf(sid);
    if (op === "key") {
      let newSeed;
      try { newSeed = b64d(String(doc.seed_b64 || "")); } catch { return reply({ error: "bad key" }, 400); }
      if (newSeed.length !== 32) return reply({ error: "bad key" }, 400);
      let pub;
      try { pub = await publicRaw(await importSeed(newSeed)); } catch { return reply({ error: "bad key" }, 400); }
      if (!(await verifyWithPub(pub, sig, msg))) return reply({ error: "key deposit signature invalid" }, 403);
      if (seed && b64e(seed) !== b64e(newSeed)) return reply({ ok: false, error: "service key already deposited; not replaced" }, 409);
      if (this.seenNonce(sid, doc.nonce)) return reply({ error: "replayed write" }, 409);
      if (!seed) this.sql.exec("INSERT INTO services (sid, seed) VALUES (?, ?)", sid, newSeed);
      return reply({ ok: true });
    }
    if (!seed) return reply({ error: "unknown service" }, 404);
    const pub = await publicRaw(await importSeed(seed));
    if (!(await verifyWithPub(pub, sig, msg))) return reply({ error: "write signature invalid" }, 403);
    if (this.seenNonce(sid, doc.nonce)) return reply({ error: "replayed write" }, 409);
    const chan = String(doc.channel_id || ""), grant = String(doc.grant_id || "");
    if (!ID_RE.test(chan) || !grant) return reply({ error: "bad channel" }, 400);
    const old = this.sql.exec("SELECT grant_id, revoked FROM channels WHERE sid = ? AND chan = ?", sid, chan).toArray()[0];
    if (op === "register") {
      if (!old) this.sql.exec("INSERT INTO channels (sid, chan, grant_id, revoked) VALUES (?, ?, ?, ?)", sid, chan, grant, doc.revoked !== false ? 1 : 0);
      if (!old && doc.revoked === false && typeof doc.key_mask_b64 === "string") {
        let m;
        try { m = b64d(doc.key_mask_b64); } catch { return reply({ ok: false, error: "bad key mask" }, 400); }
        if (m.length !== 32) return reply({ ok: false, error: "bad key mask" }, 400);
        this.sql.exec("INSERT OR IGNORE INTO key_masks (sid, chan, mask) VALUES (?, ?, ?)", sid, chan, doc.key_mask_b64);
      }
      if (!old && doc.revoked === false && typeof doc.masked_kek_sha256 === "string" && /^[0-9a-f]{64}$/.test(doc.masked_kek_sha256)) {
        this.sql.exec("INSERT OR IGNORE INTO masked_keks (sid, chan, mkek) VALUES (?, ?, ?)", sid, chan, doc.masked_kek_sha256);
      }
      if (!old && doc.revoked !== false) this.sql.exec("INSERT OR IGNORE INTO revoked_sticky (sid, chan, grant_id, revoked_at_us) VALUES (?, ?, ?, ?)", sid, chan, grant, Date.now() * 1000);
      return reply({ ok: true });  // existing record is never changed by register (sticky)
    }
    // revoke: revoke before register still leaves a revoked tombstone; grant id of an existing record is kept
    this.sql.exec("INSERT OR IGNORE INTO revoked_sticky (sid, chan, grant_id, revoked_at_us) VALUES (?, ?, ?, ?)",
      sid, chan, old ? old.grant_id : grant, Date.now() * 1000);
    this.sql.exec("DELETE FROM key_masks WHERE sid = ? AND chan = ?", sid, chan);
    this.sql.exec("DELETE FROM masked_keks WHERE sid = ? AND chan = ?", sid, chan);
    this.sql.exec(
      "INSERT INTO channels (sid, chan, grant_id, revoked, revoked_at_us) VALUES (?, ?, ?, 1, ?) " +
      "ON CONFLICT (sid, chan) DO UPDATE SET revoked = 1, revoked_at_us = excluded.revoked_at_us",
      sid, chan, old ? old.grant_id : grant, Date.now() * 1000);
    return reply({ ok: true, revoked: true });
  }
  channelState(sid, chan, grant) {
    const rows = this.sql.exec("SELECT grant_id, revoked FROM channels WHERE sid = ? AND chan = ?", sid, chan).toArray();
    const sticky = this.sql.exec("SELECT grant_id FROM revoked_sticky WHERE sid = ? AND chan = ?", sid, chan).toArray();
    if (!rows.length && !sticky.length) return "unavailable";
    const known = rows.length ? rows[0].grant_id : sticky[0].grant_id;
    if (known !== grant && !(sticky.length && sticky[0].grant_id === grant)) return "unavailable";
    return (sticky.length > 0 || (rows.length > 0 && rows[0].revoked !== 0)) ? "revoked" : "active";
  }

  async witnessOpen(doc) {
    const sid = String(doc.service_id || ""), chan = String(doc.channel_id || "");
    const grant = String(doc.grant_id || ""), nonce = String(doc.nonce || "");
    if (!ID_RE.test(sid) || !ID_RE.test(chan) || !HEX_RE.test(nonce) || !grant || grant.length > 128) return reply({ error: "bad request" }, 400);
    let masked, rpub, gpub;
    try {
      masked = b64d(String(doc.masked_kek_b64 || ""));
      rpub = b64d(String(doc.reader_public_key_b64 || ""));
      gpub = b64d(String(doc.grantee_public_key_b64 || ""));
    } catch { return reply({ error: "bad request" }, 400); }
    if (masked.length !== 32 || rpub.length !== 32 || gpub.length !== 32) return reply({ error: "bad request" }, 400);
    const bundle = doc.bundle;
    if (!bundle || typeof bundle !== "object" || bundle.grant_id !== grant || !bundle.grant || typeof bundle.grant !== "object") return reply({ error: "bad bundle" }, 400);
    const state = this.channelState(sid, chan, grant);
    if (state === "unavailable") return reply({ error: "unknown channel" }, 404);
    if (state === "revoked") return reply({ error: "GRANT_REVOKED: grant " + grant + " was revoked by the owner" }, 403);
    const km = this.sql.exec("SELECT mask FROM key_masks WHERE sid = ? AND chan = ?", sid, chan).toArray();
    const mk = this.sql.exec("SELECT mkek FROM masked_keks WHERE sid = ? AND chan = ?", sid, chan).toArray();
    let mask = null;
    try { mask = km.length ? b64d(km[0].mask) : null; } catch { mask = null; }
    if (!mask || mask.length !== 32 || !mk.length) return reply({ error: "GRANT_KEY_SHARE_UNAVAILABLE: the witness holds no key share for this export" }, 409);
    const got = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", masked)));
    if (!timingSafeEq(got, String(mk[0].mkek))) return reply({ error: "GRANT_KEY_INVALID: the presented grant key does not match this export" }, 403);
    const kek = new Uint8Array(32);
    for (let i = 0; i < 32; i++) kek[i] = masked[i] ^ mask[i];
    const g = bundle.grant;
    const byId = {};
    for (const r of (Array.isArray(bundle.records) ? bundle.records : [])) if (r && typeof r === "object") byId[r.record_id] = r;
    const out = [];
    try {
      for (const rid of g.record_ids) {
        const rec = byId[rid];
        if (!rec) return reply({ error: "BUNDLE_INVALID: missing ciphertext for record" }, 400);
        const dek = await unwrapDek(kek, g.grant_dek_envelopes[rid], rec);
        out.push(await decryptRecord(rec, dek));
      }
    } catch (e) {
      const m = String((e && e.message) || e);
      if (/^(RECORD_AUTH_FAILED|DEK_|INVALID_|BUNDLE_)/.test(m)) return reply({ error: m }, 400);
      return reply({ error: "GRANT_KEY_INVALID: capability cannot unwrap this grant" }, 400);
    }
    const seed = this.seedOf(sid);
    if (!seed) return reply({ error: "unknown channel" }, 404);
    const plain = te.encode(JSON.stringify(out));
    const eph = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
    const rkey = await crypto.subtle.importKey("raw", rpub, { name: "X25519" }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: rkey }, eph.privateKey, 256));
    const aad = te.encode(OPEN_SIG_CONTEXT + sid + "|" + chan + "|" + grant + "|" + nonce);
    const hk = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    const k = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: aad }, hk, 256));
    const n = crypto.getRandomValues(new Uint8Array(12));
    const ak = await crypto.subtle.importKey("raw", k, { name: "AES-GCM" }, false, ["encrypt"]);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: n, additionalData: aad }, ak, plain));
    const priv = await importSeed(seed);
    const body = {
      format: OPEN_FORMAT, service_id: sid, channel_id: chan, grant_id: grant, nonce,
      reader_public_key_b64: b64e(rpub), ephemeral_public_key_b64: b64e(ephPub),
      nonce_b64: b64e(n), ciphertext_b64: b64e(ct), record_count: out.length,
      status_signing_public_key_b64: b64e(await publicRaw(priv)),
      answered_at_us: Date.now() * 1000,
    };
    body.signature_b64 = b64e(await crypto.subtle.sign({ name: "Ed25519" }, priv, te.encode(OPEN_SIG_CONTEXT + jcs(body))));
    return reply(body);
  }

}

export function isWitnessPath(pathname) {
  return pathname === "/v1/revocation" || pathname.startsWith("/v1/witness/");
}

export function forwardToWitness(request, env) {
  if (!env.REVOCATION_WITNESS) return reply({ error: "revocation witness not configured" }, 503);
  const id = env.REVOCATION_WITNESS.idFromName("tilbit-v9-revocation-witness");
  return env.REVOCATION_WITNESS.get(id).fetch(request);
}
