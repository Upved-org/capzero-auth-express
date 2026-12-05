// The resource server calls this for every protected request. The token has no say in the endpoint or audience.
export async function inspectAuthorization(token, settings, send = fetch) {
  if (typeof token !== "string" || !token) return null;
  if (!settings.credentialId || !settings.credentialSecret)
    throw new Error("Resource verification is unavailable");
  const response = await send(settings.endpoint, {
    method: "POST",
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(4000),
    headers: {
      authorization:
        "Basic " +
        Buffer.from(
          settings.credentialId + ":" + settings.credentialSecret,
        ).toString("base64"),
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: new URLSearchParams({ token, token_type_hint: "access_token" }),
  });
  if (!response.ok) throw new Error("Resource verification is unavailable");
  const claims = await response.json();
  if (typeof claims?.active !== "boolean")
    throw new Error("Invalid verification response");
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (
    claims.active !== true ||
    claims.iss !== settings.issuer ||
    !audiences.includes(settings.resource) ||
    claims.client_id !== settings.clientId ||
    typeof claims.sub !== "string" ||
    !claims.sub ||
    typeof claims.exp !== "number" ||
    claims.exp <= Date.now() / 1000
  )
    return null;
  return { subject: claims.sub };
}

// Protected requests deny access whenever verification is unavailable.
export async function authorize(token, settings, send = fetch) {
  try {
    return await inspectAuthorization(token, settings, send);
  } catch {
    return null;
  }
}
