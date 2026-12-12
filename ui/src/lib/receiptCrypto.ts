// Browser-side receipt verification. canonicalReceiptV1 reproduces core/audit.py canonical_json
// byte for byte: json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).
// For these string values JSON.stringify emits the same bytes: non-ASCII stays raw, only quote,
// backslash and control characters are escaped (lowercase \u00xx), and keys are written sorted.
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import type { ReceiptRecord } from "../api";

ed.etc.sha512Sync = (...messages: Uint8Array[]) => sha512(ed.etc.concatBytes(...messages));

export type VerifyEngine = "webcrypto" | "noble";

export interface BrowserVerifyOptions {
  /** Flip one hex digit of the locally checked bytes; the signature must then fail. */
  tamper?: boolean;
}

export interface BrowserVerifyResult {
  valid: boolean;
  engine: VerifyEngine;
  /** The exact canonical JSON string whose bytes were checked. */
  canonical: string;
  tamperedIndex?: number;
}

export interface TamperSite {
  /** Canonical JSON with the single flipped digit applied. */
  text: string;
  index: number;
  from: string;
  to: string;
}

const OUTPUT_HASH_PREFIX = '"outputHash":"sha256:';
const HEX_DIGITS = "0123456789abcdef";
const TEXT_ENCODER = new TextEncoder();

export function canonicalReceiptV1(record: ReceiptRecord): string {
  return JSON.stringify({
    createdAt: record.created_at,
    inputHash: record.input_hash,
    outcome: record.outcome,
    outputHash: record.output_hash,
    publicKey: record.public_key_b64,
    receiptId: record.receipt_id,
    v: 1,
  });
}

/** Flips the first hex digit of outputHash to its successor (mod 16). Null when the field is absent. */
export function tamperCanonicalJson(canonical: string): TamperSite | null {
  const start = canonical.indexOf(OUTPUT_HASH_PREFIX);
  if (start < 0) return null;
  const index = start + OUTPUT_HASH_PREFIX.length;
  const from = canonical.charAt(index);
  const at = from.length === 1 ? HEX_DIGITS.indexOf(from) : -1;
  if (at < 0) return null;
  const to = HEX_DIGITS.charAt((at + 1) % HEX_DIGITS.length);
  return { text: canonical.slice(0, index) + to + canonical.slice(index + 1), index, from, to };
}

function base64Bytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}


/** WebCrypto when the context exposes Ed25519, otherwise noble. Any failure is valid: false. */
async function checkSignature(
  publicKey: Uint8Array<ArrayBuffer>,
  signature: Uint8Array<ArrayBuffer>,
  message: Uint8Array<ArrayBuffer>,
): Promise<{ valid: boolean; engine: VerifyEngine }> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const key = await subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]).catch(() => null);
    if (key !== null) {
      try {
        return { valid: await subtle.verify("Ed25519", key, signature, message), engine: "webcrypto" };
      } catch {
        return { valid: false, engine: "webcrypto" };
      }
    }
  }
  try {
    return { valid: ed.verify(signature, message, publicKey), engine: "noble" };
  } catch {
    return { valid: false, engine: "noble" };
  }
}

/** Verifies the receipt signature in the browser against the canonical v1 bytes. Never throws. */
export async function verifyReceiptInBrowser(
  record: ReceiptRecord,
  opts: BrowserVerifyOptions = {},
): Promise<BrowserVerifyResult> {
  const original = canonicalReceiptV1(record);
  const fallbackEngine: VerifyEngine = globalThis.crypto?.subtle ? "webcrypto" : "noble";
  const site = opts.tamper ? tamperCanonicalJson(original) : null;
  if (opts.tamper && site === null) {
    return { valid: false, engine: fallbackEngine, canonical: original };
  }
  const message = site ? site.text : original;
  try {
    const { valid, engine } = await checkSignature(
      base64Bytes(record.public_key_b64),
      base64Bytes(record.signature_b64),
      TEXT_ENCODER.encode(message),
    );
    return { valid, engine, canonical: message, tamperedIndex: site?.index };
  } catch {
    return { valid: false, engine: fallbackEngine, canonical: message, tamperedIndex: site?.index };
  }
}

/** Python string literal, single-quoted. Backslash, quote, '!' and control characters are escaped. */
function pyStr(value: string): string {
  let out = "'";
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === "\\") out += "\\\\";
    else if (ch === "'") out += "\\'";
    else if (ch === "!" || code < 0x20 || code === 0x7f) out += `\\x${code.toString(16).padStart(2, "0")}`;
    else out += ch;
  }
  return `${out}'`;
}

/** Wraps code in POSIX double quotes, escaping the four characters that stay special there. */
function shellDoubleQuote(code: string): string {
  return `"${code.replace(/[\\"$`]/g, (c) => `\\${c}`)}"`;
}

/** One-line `python -c` command that rebuilds the canonical JSON and verifies the signature. */
export function pythonVerifyCommand(record: ReceiptRecord): string {
  const body = [
    `'v':1`,
    `'receiptId':${pyStr(record.receipt_id)}`,
    `'inputHash':${pyStr(record.input_hash)}`,
    `'outputHash':${pyStr(record.output_hash)}`,
    `'outcome':${pyStr(record.outcome)}`,
    `'createdAt':${pyStr(record.created_at)}`,
    `'publicKey':${pyStr(record.public_key_b64)}`,
  ].join(",");
  const code = [
    "import base64,json",
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey",
    `b={${body}}`,
    "m=json.dumps(b,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')",
    `Ed25519PublicKey.from_public_bytes(base64.b64decode(${pyStr(record.public_key_b64)})).verify(base64.b64decode(${pyStr(record.signature_b64)}),m)`,
    "print('VERIFIED')",
  ].join(";");
  return `python -c ${shellDoubleQuote(code)}`;
}
