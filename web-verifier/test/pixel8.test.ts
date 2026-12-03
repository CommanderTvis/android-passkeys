import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import googleRoots from "../../webauthn-core/src/main/resources/google-attestation-roots.json";
import { b64urlDecode } from "../src/bytes.ts";
import { ALGS } from "../src/cose.ts";
import { verifyAssertion, verifyRegistration } from "../src/verify.ts";
import { parseCertificate, pemToDer } from "../src/x509.ts";

const dir = new URL("../../fixtures/pixel8/", import.meta.url);
const read = (name: string) => readFileSync(new URL(name, dir), "utf8");
const roots = (googleRoots as string[]).map((p) => parseCertificate(pemToDer(p)));

for (const [id, info] of Object.entries(ALGS)) {
  test("real Pixel 8 " + info.name + " verifies against Google's roots", async () => {
    const ch = JSON.parse(read(info.name + ".challenges.json")) as { create: string; get: string; origin: string; rpId: string };
    const policy = { rpId: ch.rpId, origins: [ch.origin], roots };
    const reg = await verifyRegistration(policy, read(info.name + ".registration.json"), b64urlDecode(ch.create), [Number(id)]);
    expect(reg.kind).toBe(info.kind);
    expect(reg.securityLevel).toBe(info.kind === "CLASSIC" ? "STRONGBOX" : "TRUSTED_ENVIRONMENT");
    const a = await verifyAssertion(policy, read(info.name + ".assertion.json"), b64urlDecode(ch.get), reg);
    expect(a.newSignCount).toBe(1);
  });
}
