import * as oidc from "openid-client";
import { publicSettings } from "./settings.js";

let discovery;
let discoveryKey;
export function client() {
  const { issuer, clientId } = publicSettings();
  const key = JSON.stringify([issuer, clientId]);
  if (key !== discoveryKey) {
    discovery = undefined;
    discoveryKey = key;
  }
  discovery ??= oidc
    .discovery(new URL(issuer), clientId, undefined, oidc.None())
    .then((config) => {
      oidc.enableNonRepudiationChecks(config);
      return config;
    })
    .catch((error) => {
      discovery = undefined;
      throw error;
    });
  return discovery;
}

export async function begin() {
  const config = await client();
  const settings = publicSettings();
  const verifier = oidc.randomPKCECodeVerifier();
  const state = oidc.randomState();
  const nonce = oidc.randomNonce();
  const address = oidc.buildAuthorizationUrl(config, {
    redirect_uri: settings.callback,
    resource: settings.resource,
    scope: "openid email offline_access",
    state,
    nonce,
    code_challenge_method: "S256",
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
  });
  return { address, transaction: { verifier, state, nonce } };
}

export async function redeem(address, transaction) {
  const config = await client();
  const result = await oidc.authorizationCodeGrant(
    config,
    address,
    {
      pkceCodeVerifier: transaction.verifier,
      expectedNonce: transaction.nonce,
      expectedState: transaction.state,
      idTokenExpected: true,
    },
    { resource: publicSettings().resource },
  );
  const subject = result.claims()?.sub;
  if (!subject || !result.refresh_token || !result.id_token)
    throw new Error("The authorization response is incomplete.");
  return {
    subject,
    access: result.access_token,
    refresh: result.refresh_token,
    hint: result.id_token,
  };
}

export async function rotate(session) {
  const result = await oidc.refreshTokenGrant(await client(), session.refresh, {
    resource: publicSettings().resource,
  });
  if (
    !result.refresh_token ||
    (result.id_token && result.claims()?.sub !== session.subject)
  )
    throw new Error("Refresh was refused.");
  return {
    subject: session.subject,
    access: result.access_token,
    refresh: result.refresh_token,
    hint: result.id_token ?? session.hint,
  };
}

export async function revoke(session) {
  await oidc.tokenRevocation(await client(), session.refresh, {
    token_type_hint: "refresh_token",
  });
}

export async function endAddress(hint) {
  return oidc.buildEndSessionUrl(await client(), {
    id_token_hint: hint,
    post_logout_redirect_uri: publicSettings().signedOut,
  });
}
