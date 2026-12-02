import assert from "node:assert/strict";
import test from "node:test";
import { authorize } from "../lib/introspection.js";
const settings = {
  issuer: "https://issuer.example",
  endpoint: "https://issuer.example/introspection",
  resource: "https://app.example/api/me",
  clientId: "example-client",
  credentialId: "local-test",
  credentialSecret: "synthetic-test-value",
};
const active = {
  active: true,
  iss: settings.issuer,
  aud: [settings.resource],
  client_id: settings.clientId,
  sub: "example-customer",
  exp: Date.now() / 1000 + 60,
};
test("checks every protected request and denies the first request after revocation", async () => {
  let calls = 0;
  const send = async (url, init) => {
    assert.equal(url, settings.endpoint);
    assert.equal(init.method, "POST");
    assert.equal(init.cache, "no-store");
    assert.equal(init.body.get("token"), "opaque-test-token");
    return Response.json(++calls === 1 ? active : { active: false });
  };
  assert.deepEqual(await authorize("opaque-test-token", settings, send), {
    subject: active.sub,
  });
  assert.equal(await authorize("opaque-test-token", settings, send), null);
  assert.equal(calls, 2);
});
test("denies a foreign issuer, audience, client, missing subject, expired token and unavailable issuer", async () => {
  for (const difference of [
    { iss: "https://other.example" },
    { aud: ["https://other.example"] },
    { client_id: "other" },
    { sub: "" },
    { exp: 0 },
  ]) {
    assert.equal(
      await authorize("example", settings, async () =>
        Response.json({ ...active, ...difference }),
      ),
      null,
    );
  }
  assert.equal(
    await authorize("example", settings, async () => {
      throw Error("unavailable");
    }),
    null,
  );
});
