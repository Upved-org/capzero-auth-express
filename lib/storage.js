import { createHash } from "node:crypto";
import { chmodSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

const databases = new Map();

export function environmentDatabase(settings, directory = resolve(".data")) {
  const scope = JSON.stringify([
    settings.issuer,
    settings.clientId,
    settings.resource,
    settings.origin,
  ]);
  const name = createHash("sha256").update(scope).digest("hex");
  const path = resolve(directory, name + ".sqlite");
  if (databases.has(path)) return databases.get(path);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(path);
  chmodSync(path, 0o600);
  db.exec("PRAGMA busy_timeout=3000");
  db.exec(
    "CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, phase TEXT NOT NULL, payload TEXT NOT NULL, expires INTEGER NOT NULL)",
  );
  databases.set(path, db);
  return db;
}
