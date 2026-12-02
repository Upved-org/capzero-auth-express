// The resource server calls this for every protected request. The token has no say in the endpoint or audience.
export async function authorize(token, settings, send = fetch) {
  if (
    typeof token !== "string" ||
    !token ||
    !settings.credentialId ||
    !settings.credentialSecret
  )
    return null;
  try {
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
    if (!response.ok) return null;
    const claims = await response.json();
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
  } catch {
    return null;
  }
}
