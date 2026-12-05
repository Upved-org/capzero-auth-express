import express from "express";
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import {
  authRoute,
  protectedApi,
  retryRevocations,
  sessionIdentity,
} from "./lib/handler.js";
import { publicSettings } from "./lib/settings.js";

const app = express();
app.disable("x-powered-by");
app.use((_req, res, next) => {
  res.set({
    "cache-control": "no-store",
    "referrer-policy": "strict-origin",
    "x-content-type-options": "nosniff",
  });
  next();
});
function requestOf(req) {
  return new Request(new URL(req.originalUrl, publicSettings().origin), {
    method: req.method,
    headers: new Headers(
      req.headersDistinct
        ? Object.entries(req.headersDistinct).flatMap(([k, values]) =>
            values.map((v) => [k, v]),
          )
        : req.headers,
    ),
  });
}
const handler = (fn) => async (req, res) => {
  const answer = await fn(requestOf(req));
  res.status(answer.status);
  answer.headers.forEach((value, key) => res.set(key, value));
  res.end(Buffer.from(await answer.arrayBuffer()));
};
app.options("/api/me", (req, res) => {
  if (req.get("origin") !== publicSettings().origin) return res.sendStatus(403);
  res
    .set({
      "access-control-allow-origin": publicSettings().origin,
      "access-control-allow-headers": "Authorization",
      "access-control-allow-methods": "GET",
      vary: "Origin",
    })
    .sendStatus(204);
});
app.get(
  "/api/me",
  (req, res, next) => {
    if (req.get("origin") === publicSettings().origin)
      res.set("access-control-allow-origin", publicSettings().origin);
    next();
  },
  handler(protectedApi),
);
for (const path of ["/login", "/refresh", "/logout"])
  app.post(path, handler(authRoute));
app.get("/callback", handler(authRoute));
const form = (path, text) =>
  `<form action="${path}" method="post"><button>${text}</button></form>`;
app.get(["/", "/signed-out"], (_req, res) =>
  res
    .type("html")
    .send("<h1>Customer sign-in</h1>" + form("/login", "Sign in")),
);
const escape = (text) =>
  text.replace(
    /[<>&"']/g,
    (c) =>
      ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
app.get("/account", async (req, res) => {
  const customer = await sessionIdentity(requestOf(req));
  if (!customer)
    return res
      .status(401)
      .type("html")
      .send(
        "<main><h1>Access denied</h1>" +
          form("/refresh", "Refresh session") +
          form("/login", "Sign in again") +
          "</main>",
      );
  res
    .type("html")
    .send(
      "<h1>Your account</h1><p>Signed in as " +
        escape(customer.subject) +
        "</p><a href='/api/me'>Call the protected API</a>" +
        form("/refresh", "Refresh session") +
        form("/logout", "Sign out"),
    );
});
app.use((_err, _req, res, _next) =>
  res.status(503).send("Authentication is unavailable."),
);
const timer = setInterval(() => retryRevocations().catch(() => {}), 60000);
timer.unref();
const port = Number(process.env.PORT || 3000);
if (process.env.TLS_CERT && process.env.TLS_KEY)
  createServer(
    {
      cert: readFileSync(process.env.TLS_CERT),
      key: readFileSync(process.env.TLS_KEY),
    },
    app,
  ).listen(port);
else app.listen(port, process.env.LISTEN_HOST || "127.0.0.1");
