import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import test from "node:test";
import { authRoute, protectedApi, inspectSessionIdentity, retryRevocations } from "../lib/handler.js";
import { begin, redeem, rotate, revoke, endAddress } from "../lib/oidc.js";

import { publicSettings } from "../lib/settings.js";
import { environmentDatabase } from "../lib/storage.js";

function fixture(t) {
  const issuer = `https://${randomUUID()}.example.test`;
  const origin = "https://web.example.test";
  const clientId = "example-client";
  const resource = origin + "/api/me";
  Object.assign(process.env, {
    APP_ORIGIN: origin,
    CAPZERO_ISSUER: issuer,
    CAPZERO_CLIENT_ID: clientId,
    CAPZERO_RESOURCE: resource,
    CAPZERO_API_CREDENTIAL_ID: randomUUID(),
    CAPZERO_API_CREDENTIAL_SECRET: randomUUID(),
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
  let lastRevocation;
  let sequence = 0;
  const active = new Set();
  const verifier = { available: true, subject: "customer", before: async () => {} };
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
        introspection_endpoint: issuer + "/introspect",
        revocation_endpoint: issuer + "/revoke",
        end_session_endpoint: issuer + "/end",
        id_token_signing_alg_values_supported: ["ES256"],
      });
    if (path === "/keys") return Response.json({ keys: [key] });
    const form = new URLSearchParams(options.body);
    if (path === "/introspect") {
      await verifier.before(form.get("token"));
      if (!verifier.available) return new Response(null, { status: 503 });
      return Response.json(
        active.has(form.get("token"))
          ? {
              active: true,
              iss: issuer,
              sub: verifier.subject,
              client_id: clientId,
              aud: resource,
              exp: Math.floor(Date.now() / 1000) + 300,
            }
          : { active: false },
      );
    }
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
        const access = "grant-" + ++sequence;
        active.add(access);
        return Response.json({
          access_token: access,
          token_type: "Bearer",
          refresh_token: "original",
          id_token: idToken(),
        });
      }
      assert.equal(form.get("refresh_token"), "original");
      active.add("next");
      return Response.json({
        access_token: "next",
        token_type: "Bearer",
        refresh_token: "rotated",
      });
    }
    assert.equal(path, "/revoke");
    lastRevocation = form.get("token");
    return new Response(null, { status: 200 });
  });
  function noteAuthorization(address) {
    nonce = address.searchParams.get("nonce");
    challenge = address.searchParams.get("code_challenge");
    assert.equal(address.origin, issuer);
    assert.equal(address.searchParams.get("code_challenge_method"), "S256");
    assert.equal(address.searchParams.get("resource"), resource);
  }
  return {
    issuer,
    origin,
    active,
    verifier,
    noteAuthorization,
    lastRevocation: () => lastRevocation,
  };
}

test("an authorization code starts a session, refresh keeps the audience, and logout revokes the rotated grant", async (t) => {
  const { origin, noteAuthorization, lastRevocation } = fixture(t);
  const { address, transaction } = await begin();
  noteAuthorization(address);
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
  assert.equal(lastRevocation(), "rotated");
});

test("a browser can reauthenticate after revocation and keeps its session through verifier outages", async (t) => {
  const { origin, active, verifier, noteAuthorization, lastRevocation } =
    fixture(t);
  const request = (path, method, cookie = "") =>
    new Request(origin + path, { method, headers: { origin, cookie } });
  const cookieFrom = (response) =>
    response.headers.get("set-cookie").split(";")[0];
  async function signIn(start) {
    assert.equal(start.status, 303);
    const url = new URL(start.headers.get("location"));
    noteAuthorization(url);
    const query = new URLSearchParams({
      code: "fixture",
      state: url.searchParams.get("state"),
    });
    const done = await authRoute(
      request("/callback?" + query, "GET", cookieFrom(start)),
    );
    assert.equal(done.status, 303);
    return cookieFrom(done);
  }
  const login = (cookie) => authRoute(request("/login", "POST", cookie));
  const account = (cookie) => protectedApi(request("/api/me", "GET", cookie));
  const old = await signIn(await login());
  assert.equal((await (await account(old)).json()).subject, "customer");
  assert.equal((await login(old)).headers.get("location"), origin + "/account");
  const inspect = (cookie) => inspectSessionIdentity(request("/account", "GET", cookie));
  assert.equal(await inspect(undefined), null);
  assert.equal(await inspect("__Host-capzero-session=unknown"), null);
  const pendingLogin = await login();
  assert.equal(await inspect(cookieFrom(pendingLogin)), null);
  assert.equal((await inspect(old)).subject, "customer");
  verifier.subject = "another-customer";
  assert.equal(await inspect(old), null);
  verifier.subject = "customer";
  verifier.available = false;
  assert.equal((await account(old)).status, 401);
  await assert.rejects(inspect(old), /verification is unavailable/i);
  const outage = await login(old);
  assert.equal(outage.status, 503);
  assert.equal(outage.headers.get("set-cookie"), null);
  verifier.available = true;
  assert.equal((await account(old)).status, 200);
  const [oldAccess] = active;
  active.delete(oldAccess);
  assert.equal(await inspect(old), null);
  assert.equal((await account(old)).status, 401);
  // A second tab refreshes while the first login is waiting on the old access verdict.
  const waiting = Promise.withResolvers();
  const resume = Promise.withResolvers();
  verifier.before = async (token) => {
    if (token !== oldAccess) return;
    waiting.resolve();
    await resume.promise;
  };
  const pending = login(old);
  await waiting.promise;
  const rotated = await authRoute(request("/refresh", "POST", old));
  assert.equal(rotated.status, 303);
  resume.resolve();
  assert.equal((await pending).status, 409);
  assert.equal((await account(old)).status, 200);
  active.delete("next");
  verifier.before = async () => {};
  // A failed write must leave the old local session and its refresh grant untouched.
  const db = environmentDatabase(publicSettings());
  db.exec(
    "CREATE TRIGGER fail_start BEFORE INSERT ON session WHEN NEW.phase='starting' BEGIN SELECT RAISE(ABORT,'fixture'); END",
  );
  const failed = await login(old);
  assert.equal(failed.status, 503);
  assert.equal(failed.headers.get("set-cookie"), null);
  db.exec("DROP TRIGGER fail_start");
  active.add("next");
  assert.equal((await account(old)).status, 200);
  active.delete("next");
  const fresh = await signIn(await login(old));
  assert.notEqual(fresh, old);
  await retryRevocations();
  assert.equal(lastRevocation(), "rotated");
  assert.equal((await (await account(fresh)).json()).subject, "customer");
  assert.equal((await account(old)).status, 401);
  const retired = new Request(origin + "/api/me", {
    headers: { authorization: "Bearer " + oldAccess },
  });
  assert.equal((await protectedApi(retired)).status, 401);
});

test("a closed session store propagates an operational error", async (t) => {
  const {origin} = fixture(t);
  const db = environmentDatabase(publicSettings());
  db.close();
  const request = new Request(origin+"/account",{headers:{cookie:"__Host-capzero-session=fixture"}});
  await assert.rejects(inspectSessionIdentity(request), /database is not open/i);
});
