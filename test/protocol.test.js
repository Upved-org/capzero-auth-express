import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { begin, redeem, rotate, revoke, endAddress } from "../lib/oidc.js";

test("an authorization code starts a session, refresh keeps the audience, and logout revokes the rotated grant", async (t) => {
  const issuer = "https://issuer.example.test";
  const origin = "https://web.example.test";
  const clientId = "example-client";
  const resource = origin + "/api/me";
  Object.assign(process.env, {
    APP_ORIGIN: origin,
    CAPZERO_ISSUER: issuer,
    CAPZERO_CLIENT_ID: clientId,
    CAPZERO_RESOURCE: resource,
  });
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const key = {
    ...publicKey.export({ format: "jwk" }),
    kid: "fixture",
    alg: "ES256",
    use: "sig",
  };
  let nonce, challenge;
  let revoked = false;
  function idToken() {
    const now = Math.floor(Date.now() / 1000);
    const part = (value) =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const input =
      part({ alg: "ES256", kid: key.kid }) +
      "." +
      part({
        iss: issuer,
        sub: "customer",
        aud: clientId,
        exp: now + 300,
        iat: now,
        nonce,
      });
    const signature = sign("sha256", Buffer.from(input), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    });
    return input + "." + signature.toString("base64url");
  }
  t.mock.method(globalThis, "fetch", async (url, options = {}) => {
    const path = new URL(url).pathname;
    if (path === "/.well-known/openid-configuration")
      return Response.json({
        issuer,
        authorization_endpoint: issuer + "/authorize",
        token_endpoint: issuer + "/token",
        jwks_uri: issuer + "/keys",
        revocation_endpoint: issuer + "/revoke",
        end_session_endpoint: issuer + "/end",
        id_token_signing_alg_values_supported: ["ES256"],
      });
    if (path === "/keys") return Response.json({ keys: [key] });
    const form = new URLSearchParams(options.body);
    assert.equal(form.get("client_id"), clientId);
    if (path === "/token") {
      assert.equal(form.get("resource"), resource);
      if (form.get("grant_type") === "authorization_code") {
        assert.equal(form.get("redirect_uri"), origin + "/callback");
        assert.equal(
          createHash("sha256")
            .update(form.get("code_verifier"))
            .digest("base64url"),
          challenge,
        );
        return Response.json({
          access_token: "first",
          token_type: "Bearer",
          refresh_token: "original",
          id_token: idToken(),
        });
      }
      assert.equal(form.get("refresh_token"), "original");
      return Response.json({
        access_token: "next",
        token_type: "Bearer",
        refresh_token: "rotated",
      });
    }
    assert.equal(path, "/revoke");
    assert.equal(form.get("token"), "rotated");
    revoked = true;
    return new Response(null, { status: 200 });
  });
  const { address, transaction } = await begin();
  nonce = address.searchParams.get("nonce");
  challenge = address.searchParams.get("code_challenge");
  assert.equal(address.searchParams.get("code_challenge_method"), "S256");
  assert.equal(address.searchParams.get("resource"), resource);
  const callback = new URL(origin + "/callback");
  callback.searchParams.set("code", "fixture");
  callback.searchParams.set("state", transaction.state);
  const session = await redeem(callback, transaction);
  assert.equal(session.subject, "customer");
  const refreshed = await rotate(session);
  assert.equal(refreshed.access, "next");
  assert.equal(
    (await endAddress(refreshed.hint)).searchParams.get(
      "post_logout_redirect_uri",
    ),
    origin + "/signed-out",
  );
  await revoke(refreshed);
  assert.equal(revoked, true);
});
