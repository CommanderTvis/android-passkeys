import { fail } from "./bytes.ts";

/** The CBOR subset WebAuthn uses. Integers are numbers (WebAuthn values fit), maps keep their keys as written. */
export type Cbor = number | Uint8Array | string | Cbor[] | CborMap | boolean | null;
export class CborMap {
  constructor(readonly entries: Map<number | string, Cbor>) {}
  get(k: number | string): Cbor | undefined { return this.entries.get(k); }
}

export function decodePrefix(b: Uint8Array, offset = 0): [Cbor, number] {
  let pos = offset;
  const u8 = () => { if (pos >= b.length) fail("truncated CBOR"); return b[pos++]!; };
  const arg = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) return u8();
    if (info === 25) return (u8() << 8) | u8();
    if (info === 26) return ((u8() << 24) >>> 0) + (u8() << 16) + (u8() << 8) + u8();
    if (info === 27) {
      let n = 0;
      for (let i = 0; i < 8; i++) n = n * 256 + u8();
      if (!Number.isSafeInteger(n)) fail("CBOR integer out of range");
      return n;
    }
    return fail("indefinite-length CBOR is not accepted");
  };
  const take = (n: number) => { if (n > b.length - pos) fail("truncated CBOR"); const out = b.slice(pos, pos + n); pos += n; return out; };
  const read = (depth: number): Cbor => {
    if (depth > 16) fail("CBOR nested too deeply");
    const ib = u8();
    const major = ib >> 5;
    const info = ib & 0x1f;
    switch (major) {
      case 0: return arg(info);
      case 1: return -1 - arg(info);
      case 2: return take(arg(info));
      case 3: return new TextDecoder("utf-8", { fatal: true }).decode(take(arg(info)));
      case 4: { const n = arg(info); const a: Cbor[] = []; for (let i = 0; i < n; i++) a.push(read(depth + 1)); return a; }
      case 5: {
        const n = arg(info);
        const m = new Map<number | string, Cbor>();
        for (let i = 0; i < n; i++) {
          const k = read(depth + 1);
          if (typeof k !== "number" && typeof k !== "string") fail("unsupported CBOR map key");
          if (m.has(k)) fail("duplicate CBOR map key");
          m.set(k, read(depth + 1));
        }
        return new CborMap(m);
      }
      case 7:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        return fail("unsupported CBOR simple value");
      default: return fail("unsupported CBOR major type " + major);
    }
  };
  const v = read(0);
  return [v, pos - offset];
}

export function decode(b: Uint8Array): Cbor {
  const [v, n] = decodePrefix(b);
  if (n !== b.length) fail("trailing bytes after CBOR item");
  return v;
}

export const asBytes = (v: Cbor | undefined, what: string): Uint8Array => v instanceof Uint8Array ? v : fail(what + " is not a byte string");
export const asInt = (v: Cbor | undefined, what: string): number => typeof v === "number" ? v : fail(what + " is not an integer");
export const asText = (v: Cbor | undefined, what: string): string => typeof v === "string" ? v : fail(what + " is not a text string");
export const asMap = (v: Cbor | undefined, what: string): CborMap => v instanceof CborMap ? v : fail(what + " is not a map");
