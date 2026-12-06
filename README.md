# CapZero Auth for Express

Run a customer-facing Express app or use its protected API as the resource server for a separate browser or mobile client. It uses authorization code with S256 PKCE and checks each protected request against the registered issuer.

[Open the CapZero Auth quickstart](https://docs.capzero.ai/auth/web-quickstarts/#express)

1. Install Node.js 24 or later. Run `npm ci` and copy `.env.example` to `.env`.
2. Open **Auth → Developer → Application settings** and connect a **Development** application. For this example use `https://localhost:3000/callback`, `https://localhost:3000/signed-out` and `https://localhost:3000/api/me`. Copy the issuer, client ID and API resource into the environment file. Issue a server credential and set its ID and value only on this server.
3. Serve the app over HTTPS. Use a trusted local development certificate and key, set `TLS_CERT` and `TLS_KEY` to their local paths, then run `npm run dev`. Alternatively terminate HTTPS at a reverse proxy in front of the loopback listener. Configure the proxy to omit request query strings, cookies and authorization headers from logs.
4. Invite an address in **Users → All users**. Open the app, sign in with its code, then call the protected API. Refresh and sign out using the account buttons. Revocation denies the next protected request. On the denied account page, **Refresh session** can renew an expired access token with a still-valid grant. Choose **Sign in again** to replace the denied session with a new authorization in the same browser. If the verifier is temporarily unavailable, retry after service returns.
5. For a separate frontend use its exact origin as `APP_ORIGIN` and register that client's callback. The frontend sends a Bearer access token to this server's `GET /api/me`. Only the server receives the introspection credential. The API allows the configured browser origin.

The server-only `authRoute(request)`, `sessionIdentity(request)` and `protectedApi(request)` exports also work in Node-based server frameworks that adapt standard Web requests. Sessions in this example use a private SQLite directory for a single persistent process. Multi-instance deployments need a shared transactional store. Run `npm test` for the synthetic OIDC and isolation checks.

Page middleware can use `inspectSessionIdentity(request)` to choose a response. It returns the verified subject for an active session and `null` for a missing or rejected session. If the verifier or session store is unavailable, it throws. Serve a retryable 503 in that case and keep the browser’s session cookie. Use a 401 with a sign-in action when it returns `null`. Leave the cookie for the existing `/login` recovery handler to retire atomically. The original `sessionIdentity` helper returns null during verifier outages.

## Add to an existing application

Mount the routes from server.js on your HTTPS application. Keep the `lib/` modules on the server, set the registered issuer and audience, and supply the API credential through your server environment. Call `protectedApi` for a bearer-token resource and `sessionIdentity` before serving an authenticated page. Retain the origin check on session-changing POST requests. Render a recovery form that posts to /login on a denied account page. Schedule retryRevocations periodically in long-running server or scheduled-job environments so queued grant revocations complete.
