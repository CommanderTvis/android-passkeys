import { fail } from "./bytes.ts";

/** Minimal DER reader for X.509 and Android's KeyDescription. */
export interface Der {
  tag: number;
  /** Bytes of the whole TLV, header included. */
  tlv: Uint8Array;
  content: Uint8Array;
}

export function readAt(b: Uint8Array, off: number): [Der, number] {
  let p = off;
  if (p + 2 > b.length) fail("truncated DER");
  let tag = b[p++]!;
  if ((tag & 0x1f) === 0x1f) {
    let t = 0;
    let x: number;
    do { x = b[p++]!; t = (t << 7) | (x & 0x7f); } while (x & 0x80);
    tag = tag * 0x1000000 + t;
  }
  let len = b[p++]!;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) fail("unsupported DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p++]!;
  }
  if (p + len > b.length) fail("truncated DER");
  return [{ tag, tlv: b.subarray(off, p + len), content: b.subarray(p, p + len) }, p + len];
}

export function parse(b: Uint8Array): Der {
  const [d, end] = readAt(b, 0);
  if (end !== b.length) fail("trailing bytes after DER");
  return d;
}

export function children(d: Der): Der[] {
  const out: Der[] = [];
  let p = 0;
  while (p < d.content.length) {
    const [c, next] = readAt(d.content, p);
    out.push(c);
    p = next;
  }
  return out;
}

export function intValue(d: Der): number {
  const c = d.content;
  if (c.length === 0 || c.length > 6) fail("DER integer of unsupported length");
  let v = c[0]! & 0x80 ? -1 : 0;
  for (const x of c) v = v * 256 + x;
  return v;
}

export function oidString(d: Der): string {
  const c = d.content;
  const parts: number[] = [];
  const first = c[0]!;
  parts.push(Math.floor(first / 40), first % 40);
  let v = 0;
  for (let i = 1; i < c.length; i++) {
    v = v * 128 + (c[i]! & 0x7f);
    if (!(c[i]! & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}

export const highTag = (n: number) => 0xbf * 0x1000000 + n;
