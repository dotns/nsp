// PHASE: 17-crypto; OWNER: crypto-at-rest-suite; QUARANTINED: false; SINCE: pre-2026-05-22
// Phase 17 — Crypto at-rest sealing (PLAN-002 section L).
//
// `crates/core/src/crypto.rs` seals each user-secret blob with
// XChaCha20-Poly1305 (24-byte nonce + ciphertext + 16-byte tag). The
// API returns plaintext material exactly once on enable / rotate;
// the DB column holding the same material must NOT carry those
// plaintext bytes. This phase enables SS, WG, and proxy for a fresh
// user and verifies each *_enc column is sealed by comparing the
// plaintext bytes against the on-disk blob.
//
// Wrong-master-key reboot and master-key-disabled mode each need a
// new compose mode that swaps `NSP_MASTER_KEY` between boots while
// keeping the volume — that lands in a later PLAN-002 phase (see
// DEFERRED.md).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import type { Client } from "./lib/client.ts";
import {
  copyNspDbToTester,
  removeSqlite,
  sqliteSelect,
} from "./lib/dbtools.ts";
import { bootstrapClient, uniqueSuffix } from "./lib/setup.ts";
import type {
  ProxyEnableResponse,
  SsEnableResponse,
  User,
  WgEnableResponse,
} from "./lib/types.ts";

let client: Client;
let userId = "";
let dbCopy = "";
const plaintext = {
  /** Per-user iPSK, hex from the API. */
  ssPsk: "",
  /** Base64 preshared key returned alongside the WG enable response. */
  wgPsk: "",
  /** UTF-8 proxy password. */
  proxyPassword: "",
};

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i >> 1] = parseInt(hex.slice(i, i + 2), 16);
  }
  return out;
}

function bytesContain(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

beforeAll(async () => {
  client = await bootstrapClient();
  const suffix = uniqueSuffix();
  const user = await client.ok<User>("POST", "/api/users", {
    name: `crypto-${suffix}`,
  });
  userId = user.id;

  const ss = await client.ok<SsEnableResponse>(
    "POST",
    `/api/users/${userId}/ss`,
  );
  plaintext.ssPsk = ss.psk;

  const wg = await client.ok<WgEnableResponse>(
    "POST",
    `/api/users/${userId}/wg`,
    {},
  );
  plaintext.wgPsk = wg.secrets?.preshared_key ?? "";

  const proxy = await client.ok<ProxyEnableResponse>(
    "POST",
    `/api/users/${userId}/proxy`,
    {},
  );
  plaintext.proxyPassword = proxy.password;

  dbCopy = await copyNspDbToTester(`crypto-${suffix}`);
});

afterAll(async () => {
  if (client && userId) {
    await client.status("DELETE", `/api/users/${userId}/ss`);
    await client.status("DELETE", `/api/users/${userId}/proxy`);
    await client.status("DELETE", `/api/users/${userId}`);
  }
  if (dbCopy) {
    await removeSqlite(dbCopy);
  }
});

async function readBlob(query: string): Promise<Uint8Array> {
  const hex = await sqliteSelect(dbCopy, query);
  if (!hex) {
    throw new Error(`sqlite returned no row for: ${query}`);
  }
  return hexToBytes(hex.toLowerCase());
}

describe("phase 17 — at-rest sealing", () => {
  test("ss_credentials.psk_enc does not contain plaintext iPSK", async () => {
    const enc = await readBlob(
      `SELECT lower(hex(psk_enc)) FROM ss_credentials WHERE user_id = '${userId}'`,
    );
    // Sealed envelope is 24-byte nonce + ciphertext + 16-byte tag,
    // so for a 32-byte PSK the blob must be at least 32 + 24 + 16
    // bytes long — definitely longer than the plaintext alone.
    expect(enc.length).toBeGreaterThan(plaintext.ssPsk.length / 2);
    const ptBytes = hexToBytes(plaintext.ssPsk);
    expect(bytesContain(enc, ptBytes)).toBe(false);
  });

  test("wg_peers.preshared_key_enc does not contain plaintext PSK", async () => {
    expect(plaintext.wgPsk).toBeTruthy();
    const enc = await readBlob(
      `SELECT lower(hex(preshared_key_enc)) FROM wg_peers WHERE user_id = '${userId}'`,
    );
    // Decode base64 plaintext into raw bytes; the on-disk blob must
    // not contain that byte run.
    const ptBytes = new Uint8Array(Buffer.from(plaintext.wgPsk, "base64"));
    expect(ptBytes.length).toBeGreaterThan(0);
    expect(enc.length).toBeGreaterThan(ptBytes.length);
    expect(bytesContain(enc, ptBytes)).toBe(false);
  });

  test("proxy_credentials.password_enc does not contain plaintext password", async () => {
    expect(plaintext.proxyPassword.length).toBeGreaterThan(0);
    const enc = await readBlob(
      `SELECT lower(hex(password_enc)) FROM proxy_credentials WHERE user_id = '${userId}'`,
    );
    const ptBytes = new Uint8Array(
      Buffer.from(plaintext.proxyPassword, "utf-8"),
    );
    expect(enc.length).toBeGreaterThan(ptBytes.length);
    expect(bytesContain(enc, ptBytes)).toBe(false);
  });

  test("sealed blobs differ from each other (independent nonces)", async () => {
    // Two distinct sealed columns with distinct plaintexts must not
    // share leading 24 bytes — XChaCha20-Poly1305 prefixes the
    // ciphertext with a freshly-generated nonce per write.
    const ss = await readBlob(
      `SELECT lower(hex(psk_enc)) FROM ss_credentials WHERE user_id = '${userId}'`,
    );
    const wg = await readBlob(
      `SELECT lower(hex(preshared_key_enc)) FROM wg_peers WHERE user_id = '${userId}'`,
    );
    const prefixLen = 24;
    let same = true;
    for (let i = 0; i < prefixLen; i++) {
      if (ss[i] !== wg[i]) {
        same = false;
        break;
      }
    }
    expect(same).toBe(false);
  });
});
