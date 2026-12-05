import { client } from "./oidc.js";
import { publicSettings } from "./settings.js";
import { inspectAuthorization } from "./introspection.js";

// Login needs to distinguish a denied session from a temporarily unavailable verifier.
export async function inspectIdentity(token) {
  const endpoint = (await client()).serverMetadata().introspection_endpoint;
  const settings = publicSettings();
  if (!endpoint || new URL(endpoint).origin !== settings.issuer)
    throw new Error("Resource verification is unavailable");
  return inspectAuthorization(token, {
    ...settings,
    endpoint,
    credentialId: process.env.CAPZERO_API_CREDENTIAL_ID,
    credentialSecret: process.env.CAPZERO_API_CREDENTIAL_SECRET,
  });
}

export async function identity(token) {
  try {
    return await inspectIdentity(token);
  } catch {
    return null;
  }
}
