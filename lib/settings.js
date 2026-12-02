function setting(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name} in the server environment.`);
  return value;
}

export function publicSettings() {
  const origin = new URL(setting("APP_ORIGIN")).origin;
  const issuer = new URL(setting("CAPZERO_ISSUER"));
  const resource = new URL(setting("CAPZERO_RESOURCE"));
  if (
    [new URL(origin), issuer, resource].some(
      (url) =>
        url.protocol !== "https:" ||
        url.username ||
        url.password ||
        url.hash ||
        url.search,
    )
  ) {
    throw new Error("Use the registered HTTPS settings from your application.");
  }
  return {
    origin,
    issuer: issuer.origin,
    clientId: setting("CAPZERO_CLIENT_ID"),
    resource: resource.href,
    callback: origin + "/callback",
    signedOut: origin + "/signed-out",
  };
}
