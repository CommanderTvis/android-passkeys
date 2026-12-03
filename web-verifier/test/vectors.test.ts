import { describe, expect, test } from "bun:test";
import { b64urlDecode } from "../src/bytes.ts";
import type { Kind } from "../src/cose.ts";
import { type Policy, type SecurityLevel, verifyAssertion, verifyRegistration } from "../src/verify.ts";
import { parseCertificate, pemToDer } from "../src/x509.ts";
import vectors from "../../fixtures/vectors.json";

interface Case {
  name: string;
  ceremony: "registration" | "assertion";
  response: string;
  challenge: string;
  requestedAlgs?: number[];
  expectedKind?: Kind;
  requiredKind?: Kind;
  stored?: { credentialId: string; publicKeyCose: string; signCount: number; kind: Kind };
  expect: { ok: boolean; kind?: Kind; alg?: number; securityLevel?: SecurityLevel; newSignCount?: number; reason?: string };
}

const policy: Policy = {
  rpId: vectors.rpId,
  origins: [vectors.origin],
  roots: [parseCertificate(pemToDer(vectors.trustRootPem))],
};

function escape(s: string): string {
  return s.replace(/[.*+?^$(){}|[\]\\]/g, (m) => "\\" + m);
}

describe("webauthn-core vectors", () => {
  for (const c of vectors.cases as Case[]) {
    test(c.name, async () => {
      if (c.ceremony === "registration") {
        const run = verifyRegistration(policy, c.response, b64urlDecode(c.challenge), c.requestedAlgs ?? [], c.expectedKind);
        if (c.expect.ok) {
          const r = await run;
          expect(r.kind).toBe(c.expect.kind!);
          expect(r.alg).toBe(c.expect.alg!);
          expect(r.securityLevel).toBe(c.expect.securityLevel!);
        } else {
          await expect(run).rejects.toThrow(new RegExp(escape(c.expect.reason!), "i"));
        }
      } else {
        const s = c.stored!;
        const stored = { credentialId: b64urlDecode(s.credentialId), publicKeyCose: b64urlDecode(s.publicKeyCose), signCount: s.signCount, kind: s.kind, alg: 0, securityLevel: "STRONGBOX" as const };
        const run = verifyAssertion(policy, c.response, b64urlDecode(c.challenge), stored, c.requiredKind);
        if (c.expect.ok) {
          const r = await run;
          expect(r.newSignCount).toBe(c.expect.newSignCount!);
          expect(r.kind).toBe(c.expect.kind!);
        } else {
          await expect(run).rejects.toThrow(new RegExp(escape(c.expect.reason!), "i"));
        }
      }
    });
  }
});
