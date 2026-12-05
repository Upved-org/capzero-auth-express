import { randomBytes } from "node:crypto";
import { parse, serialize } from "cookie";
import { identity, inspectIdentity } from "./api.js";
import { begin, redeem, rotate, revoke, endAddress } from "./oidc.js";
import { publicSettings } from "./settings.js";
import { environmentDatabase } from "./storage.js";

const cookieName = "__Host-capzero-session";
const cookie = (value, maxAge) =>
  serialize(cookieName, value, {
    secure: true,
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge,
  });
const denied = (status = 401) =>
  new Response("Access denied.", {
    status,
    headers: { "cache-control": "no-store" },
  });
function redirect(url, sessionCookie) {
  const headers = new Headers({
    location: String(url),
    "cache-control": "no-store",
    "referrer-policy": "strict-origin",
  });
  if (sessionCookie) headers.set("set-cookie", sessionCookie);
  return new Response(null, { status: 303, headers });
}
function rowFor(request, phase) {
  const settings = publicSettings();
  const id = parse(request.headers.get("cookie") ?? "")[cookieName];
  if (!id) return null;
  const row = environmentDatabase(settings)
    .prepare("SELECT payload FROM session WHERE id=? AND phase=? AND expires>?")
    .get(id, phase, Date.now());
  return row
    ? { id, ...JSON.parse(row.payload), storedPayload: row.payload }
    : null;
}
function store(phase, value, seconds) {
  const db = environmentDatabase(publicSettings());
  db.prepare(
    "DELETE FROM session WHERE expires < ? AND phase != 'revoking'",
  ).run(Date.now());
  const id = randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO session VALUES(?,?,?,?)").run(
    id,
    phase,
    JSON.stringify(value),
    Date.now() + 1000 * seconds,
  );
  return cookie(id, seconds);
}
async function verifiedSession(request, verify) {
  const session = rowFor(request, "active");
  if (!session) return null;
  const customer = await verify(session.access);
  return customer?.subject === session.subject ? customer : null;
}
export function sessionIdentity(request) {
  return verifiedSession(request, identity);
}
// Page middleware can distinguish a rejected customer from a verifier outage.
export function inspectSessionIdentity(request) {
  return verifiedSession(request, inspectIdentity);
}

export async function protectedApi(request) {
  const credential = request.headers.get("authorization");
  const customer =
    credential === null
      ? await sessionIdentity(request)
      : await identity(/^Bearer ([^\s,]+)$/i.exec(credential)?.[1]);
  return customer
    ? Response.json(customer, {
        headers: { "cache-control": "no-store", vary: "Cookie, Authorization" },
      })
    : denied();
}

export async function retryRevocations() {
  const db = environmentDatabase(publicSettings());
  const cursor = db
    .prepare(
      "SELECT id,payload FROM session WHERE phase='revoking' ORDER BY expires LIMIT 20",
    )
    .all();
  await Promise.allSettled(
    cursor.map(async (row) => {
      await revoke(JSON.parse(row.payload));
      db.prepare("DELETE FROM session WHERE id=? AND phase='revoking'").run(
        row.id,
      );
    }),
  );
}

// Mount these exact paths in the framework. Requests and responses use the standard Web API.
export async function authRoute(request) {
  const settings = publicSettings();
  const db = environmentDatabase(settings);
  const url = new URL(request.url);
  if (
    request.method === "POST" &&
    request.headers.get("origin") !== settings.origin
  )
    return denied(403);
  try {
    if (url.pathname === "/login" && request.method === "POST") {
      const active = rowFor(request, "active");
      if (active) {
        const verified = await inspectIdentity(active.access);
        if (verified && verified.subject === active.subject)
          return redirect(settings.origin + "/account");
      } else if (rowFor(request, "refreshing")) {
        return denied(409);
      }
      const { address, transaction } = await begin();
      db.exec("BEGIN IMMEDIATE");
      let nextCookie;
      try {
        if (
          active &&
          !db
            .prepare(
              "UPDATE session SET phase='revoking' WHERE id=? AND phase='active' AND payload=?",
            )
            .run(active.id, active.storedPayload).changes
        ) {
          db.exec("ROLLBACK");
          return denied(409);
        }
        nextCookie = store("starting", transaction, 600);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      // Node framework integrations also retry queued revocations when a person signs in.
      void retryRevocations().catch(() => {});
      return redirect(address, nextCookie);
    }
    if (url.pathname === "/callback" && request.method === "GET") {
      const start = rowFor(request, "starting");
      if (
        !start ||
        !db
          .prepare("DELETE FROM session WHERE id=? AND phase='starting'")
          .run(start.id).changes
      )
        return denied();
      const callback = new URL(settings.callback);
      callback.search = url.search;
      const session = await redeem(callback, start);
      return redirect(
        settings.origin + "/account",
        store("active", session, 8 * 3600),
      );
    }
    if (url.pathname === "/refresh" && request.method === "POST") {
      const session = rowFor(request, "active");
      if (
        !session ||
        !db
          .prepare(
            "UPDATE session SET phase='refreshing' WHERE id=? AND phase='active'",
          )
          .run(session.id).changes
      )
        return denied();
      try {
        const next = await rotate(session);
        db.prepare(
          "UPDATE session SET phase='active',payload=? WHERE id=? AND phase='refreshing'",
        ).run(JSON.stringify(next), session.id);
        return redirect(settings.origin + "/account");
      } catch {
        db.prepare(
          "UPDATE session SET phase='revoking' WHERE id=? AND phase='refreshing'",
        ).run(session.id);
        return denied();
      }
    }
    if (url.pathname === "/logout" && request.method === "POST") {
      const active = rowFor(request, "active");
      if (active)
        db.prepare(
          "UPDATE session SET phase='revoking' WHERE id=? AND phase='active'",
        ).run(active.id);
      const session = rowFor(request, "revoking");
      if (!session)
        return rowFor(request, "refreshing")
          ? denied(409)
          : redirect(settings.signedOut, cookie("", 0));
      const destination = await endAddress(session.hint);
      await revoke(session);
      db.prepare("DELETE FROM session WHERE id=? AND phase='revoking'").run(
        session.id,
      );
      return redirect(destination, cookie("", 0));
    }
    return denied(404);
  } catch {
    return new Response("Authentication could not finish. Try again.", {
      status: 503,
      headers: { "cache-control": "no-store" },
    });
  }
}
