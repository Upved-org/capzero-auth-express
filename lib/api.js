import { client } from "./oidc.js";
import { publicSettings } from "./settings.js";
import { authorize } from "./introspection.js";

export async function identity(token) {
  try {
    const endpoint = (await client()).serverMetadata().introspection_endpoint;
    const settings = publicSettings();
    if (!endpoint || new URL(endpoint).origin !== settings.issuer) return null;
    return await authorize(token, {
      ...settings,
      endpoint,
      credentialId: process.env.CAPZERO_API_CREDENTIAL_ID,
      credentialSecret: process.env.CAPZERO_API_CREDENTIAL_SECRET,
    });
  } catch {
    return null;
  }
}
