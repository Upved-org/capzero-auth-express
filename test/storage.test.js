import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { environmentDatabase } from "../lib/storage.js";

test("changing an issuer, client, resource or app origin isolates stored sessions and pending revocations", () => {
  const dir = mkdtempSync(join(tmpdir(), "oidc-session-"));
  const original = {
    issuer: "https://login.example.test",
    clientId: "development",
    resource: "https://dev.example.test/api",
    origin: "https://dev.example.test",
  };
  const db = environmentDatabase(original, dir);
  db.prepare("INSERT INTO session VALUES (?, ?, ?, ?)").run(
    "old",
    "revoking",
    "synthetic",
    Date.now() + 1000,
  );
  for (const key of Object.keys(original)) {
    const other = environmentDatabase(
      { ...original, [key]: original[key] + "-changed" },
      dir,
    );
    assert.equal(other.prepare("SELECT count(*) AS n FROM session").get().n, 0);
  }
  assert.equal(
    environmentDatabase(original, dir)
      .prepare("SELECT count(*) AS n FROM session")
      .get().n,
    1,
  );
});
