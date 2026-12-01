# Authsignal + PingOne integration

This server adds Authsignal MFA to PingOne and PingOne DaVinci. It is a small OpenID Connect provider: PingOne redirects the user to it after the first factor, it runs an Authsignal Flow, and it returns a signed ID token that says the user passed.

PingOne stays the identity provider. The customer's application does not change and never talks to Authsignal.

## How it works

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as PingOne / DaVinci
    participant S as This server
    participant A as Authsignal

    B->>P: Sign in (username + password)
    P-->>B: 302 /oidc-provider/authorize?login_hint=<user>&state=...
    B->>S: GET /oidc-provider/authorize
    S->>A: POST /v1/flows (start the flow for that user)
    A-->>S: challengeUrl
    S-->>B: 302 challengeUrl
    B->>A: User enrolls or verifies in the hosted UI
    A-->>B: 302 /oidc-provider/callback?state=...&challenge_token=...
    B->>S: GET /oidc-provider/callback
    S->>A: POST /v1/flows/verify (single use)
    A-->>S: CHALLENGE_SUCCEEDED + completed steps
    S-->>B: 302 PingOne redirect_uri?code=...&state=...
    B->>P: code
    P->>S: POST /oidc-provider/token
    S-->>P: signed ID token
```

The server needs to exist because Authsignal's own OIDC endpoints are not a plain authorization-code provider. The v1 endpoints need a server-side `/init-auth` call before the redirect, and the v2 endpoints only return an ID token by `form_post`. PingOne and DaVinci both expect the standard code flow, which is what this server gives them.

The user arrives in `login_hint`. PingOne sends the signed-in username when "Pass user context to provider" is on, and DaVinci sends whatever you put in the node's query parameters. That value becomes the Authsignal `userId`.

## What has been tested

The DaVinci path works end to end against a real Authsignal tenant: a DaVinci flow redirects to Authsignal with no button press, the user enrolls by email OTP, and DaVinci receives and accepts the ID token. The same round trip passes with the stand-in relying party in `test/rp-stub.mjs`.

The demo app (widget, Authsignal, back to the app, dashboard) works end to end against the same real tenant with email OTP, and with the stand-in Authsignal in `test/mock-authsignal.mjs`.

The MFA flow works end to end through the demo app with a real PingOne directory user: the user registers in PingOne, PingOne checks the password, Authsignal enrolls and verifies the second factor with the PingOne user ID as `login_hint`, and the app receives a signed result that names that user.

The PingOne authentication policy path works end to end with the React app in `spa/`: the app redirects to PingOne's sign-in page, PingOne checks the password, its sign-on policy sends the user to this server as an external identity provider, Authsignal enrolls and verifies by email OTP, and PingOne returns the user to the app with tokens for the PingOne user who signed in.

## Quick start

```bash
npm install
cp .env.example .env
npm run dev
```

Fill in `.env` first. The provider turns on when `OIDC_PROVIDER_CLIENT_ID`, `OIDC_PROVIDER_CLIENT_SECRET` and `OIDC_PROVIDER_REDIRECT_URIS` are all set.

PingOne only accepts HTTPS endpoints, so for local work put a tunnel in front of port 3000 and set `APP_BASE_URL` to the tunnel URL. `APP_BASE_URL` is also the token issuer, so the connector in PingOne has to be updated whenever the URL changes.

```bash
cloudflared tunnel --url http://localhost:3000
```

## Authsignal setup

Create an action of type Flows in the Authsignal portal and publish it. The code defaults to `pingone-mfa` and can be changed with `AUTHSIGNAL_FLOW_ACTION_CODE`.

The flow has to cope with users who have no authenticator yet. A plain Verification step fails straight away for them, so branch first:

```
Start
  Rule "User not enrolled" (number of enrolled authenticators is 0)
    Yes: Enrollment step (required), then Complete
    No:  Verification step, then Complete
```

The server reports MFA only when the flow completes at least one enrollment or verification step. A flow that reaches Complete without one is returned to PingOne as `access_denied`.

## DaVinci setup

1. In DaVinci, add a connector of type "OIDC & OAuth IdP".
2. On the General tab set Auth Type to OpenId, then fill in the endpoints from `{APP_BASE_URL}/.well-known/openid-configuration`: issuer, authorization, token and user info.
3. Set App ID to `OIDC_PROVIDER_CLIENT_ID`, Client Secret to `OIDC_PROVIDER_CLIENT_SECRET`, Scope to `openid`, and turn on Use State.
4. Copy the connector's Redirect URL into `OIDC_PROVIDER_REDIRECT_URIS` and restart the server. It looks like `https://auth.pingone.com/<envId>/davinci/oauth2/callback`.
5. On the Attribute Mapping tab map `sub` to `username`. DaVinci refuses to run the connector without a username mapping.
6. In your flow, add the connector with the Sign On capability. Add a query parameter with key `login_hint` and the user's identifier as the value, and turn on Skip Button Press so the browser redirects without a click.
7. Branch on the node's result. A failed or abandoned challenge comes back as an OAuth error, not as a successful sign-on.

### Ready-made flows

`davinci/` has two flows built on these steps, as importable JSON with the environment IDs replaced by placeholders.

| File | What it does |
|---|---|
| `pingone-signon-authsignal-mfa.template.json` | Ping's sign-on template (PingOne password, registration, recovery) with an Authsignal step after the password check. This is the MFA setup. It needs PingOne SSO users in the environment. Its success response carries `p1UserId` and `authMethod: "mfa"`. The demo app can use it too. |
| `authsignal-passwordless.template.json` | Asks for a username, hands the user to Authsignal, and ends with a success response that carries the `username`. Authsignal is the only factor, so anyone who enters a new username can enrol it. Use it for demos and for environments without a user directory. The demo app below uses it. |

The two `build_*.py` scripts regenerate the files from DaVinci exports. After importing a flow, right-click the Authsignal node and choose Change Linked Connector, because DaVinci points imported nodes at the first connection of the same type it finds, which may not be the one you configured.

## Demo app

The server also hosts a small application at `/` that signs in the way a customer's app would. It embeds the DaVinci widget: the flow's form renders inside the app's own page, the browser goes to Authsignal and comes back to the app, and the app opens its dashboard. The user never sees a DaVinci-hosted page.

```mermaid
sequenceDiagram
    participant B as Browser (app page + widget)
    participant D as Demo app server (/demo)
    participant P as DaVinci
    participant S as OIDC provider (/oidc-provider)
    participant A as Authsignal

    B->>D: GET /demo/davinci/start
    D->>P: GET sdktoken (API key stays on the server)
    D-->>B: SDK token + nonce (nonce also set as a cookie)
    B->>P: widget runs the flow: username form
    P-->>B: redirect to /oidc-provider/authorize?login_hint=<username>
    B->>S: starts the Authsignal Flow
    B->>A: User enrolls or verifies
    A-->>B: back to the provider, then to DaVinci with a code
    P->>S: token exchange, ID token accepted
    P-->>B: redirect to the app page with ?continueToken=...
    B->>P: widget continues the flow
    P-->>B: success response signed by DaVinci
    B->>D: POST /demo/davinci/complete (signed response)
    D-->>B: session cookie, dashboard
```

### Why the widget and not a redirect

A DaVinci Application has OIDC endpoints of its own (`.../davinci/policy/<policyId>/authorize`), but on their own they do not send the browser back to the app. The flow runs and then stops on a DaVinci page: "Screen type is not supported" after an external redirect, a blank page otherwise. Ping documents the redirect launch only through a PingOne application, with the flow ending in the PingOne Authentication connector, which signs in a PingOne directory user. The widget needs only the DaVinci Application, so it is the method that works in a DaVinci-only environment.

### Set up

1. In DaVinci go to Applications, add an application and open it. Copy the Company ID and API Key from the General tab.
2. On the Flow Policy tab add a policy, pick the passwordless flow at Latest Version, and give it a weight of 100. Copy the Policy ID. To demo MFA instead, pick the PingOne sign-on flow; the rest of the steps are the same.
3. Open the "OIDC & OAuth IdP" connection that points at this server and set Application Return To URL to `{APP_BASE_URL}/`. DaVinci sends the browser there with a `continueToken` after Authsignal. The setting belongs to the connection, so flows that use the same connection on a DaVinci-hosted page will also return to the app; use a separate connection for those.
4. In the flow, open the final Send Success JSON Response node and turn on Signed Response. Set Validity to a short time such as `120000` (two minutes).
5. In the flow's Input Schema add a String parameter named `nonce`. Leave it optional if you also run the flow from DaVinci's Try Flow button, which sends no parameters; the server refuses a result without a matching nonce either way. Leave Return Request Parameters on in the success node so the nonce comes back in the signed response.
6. Save and deploy the flow, then put the values from steps 1 and 2 into the `DAVINCI_*` variables in `.env`.

### What the server trusts

The widget hands the flow's result to JavaScript in the page, so the page could claim anything. The server accepts only the `signedResponse` JWT and checks:

- the signature, against the environment's keys at `https://auth.pingone.com/<envId>/davinci/.well-known/jwks.json`, and the expiry
- `usage` is `flowResponse` and `companyId` is this environment (other tokens signed with the same keys, such as the SDK token, are refused)
- `flowId`, when `DAVINCI_FLOW_ID` is set
- `parameters.nonce` equals the nonce in this browser's signed cookie
- the interaction has not been used for a session before

The user comes from the signed `additionalProperties`: `username` from the passwordless flow, `p1UserId` from the PingOne sign-on flow. Either is the value the flow sent to Authsignal as `login_hint`, so it is also the Authsignal user ID. When the flow also returns `authMethod: "mfa"`, the dashboard shows the session as a PingOne password plus an Authsignal second factor. The dashboard shows it with the authenticators the user has in Authsignal, and Manage Authenticators opens the Authsignal settings page for that user.

Two details that cost time: the widget must run with `includeHttpCredentials: false`, because DaVinci answers its calls with `Access-Control-Allow-Origin: *` and browsers refuse that for requests carrying cookies. And the sign-in page needs a looser Content Security Policy than the rest of the app (Ping's asset host, inline script and `eval` for the flow's Custom HTML nodes); the server applies it to that page only.

## PingOne authentication policy setup

This is the setup without DaVinci: PingOne's own sign-on policy runs Authsignal as a step after the password.

1. Go to Integrations > External IdPs and add an OpenID Connect provider.
2. Enter the client ID and secret from `OIDC_PROVIDER_CLIENT_ID` and `OIDC_PROVIDER_CLIENT_SECRET`.
3. Fill in Issuer, JWKS, Authorization, Token and User Information endpoints from `{APP_BASE_URL}/.well-known/openid-configuration`. The Use Discovery Document button did not fill them in our test, so enter them by hand.
4. Set Token Endpoint Authentication Method to Client Secret Basic and Requested Scopes to `openid`, and enable PKCE. Leave the attribute mapping at its default (Username from `providerAttributes.sub`).
5. Copy the Callback URL PingOne shows (`https://auth.pingone.com/<envId>/rp/callback/openid_connect`) into `OIDC_PROVIDER_REDIRECT_URIS` and restart the server.
6. Go to Authentication > Authentication and add a policy. Make the first step Login and the second step External Identity Provider, and pick the new provider. With nothing selected under Required When, the step runs on every sign-in.
7. Turn on "Pass user context to provider" so PingOne sends the user as `login_hint`.
8. Assign the policy to an application on its Policies tab.

What the first live run showed:

- PingOne sends the PingOne username as `login_hint` for a user who is not yet linked, so the username becomes the Authsignal user ID. The DaVinci sign-on flow in `davinci/` sends the PingOne user ID instead. Pick one for both paths, or the same person ends up as two Authsignal users, and Authsignal refuses to enroll an email that the other one already holds ("Account already exists").
- PingOne links the returned `sub` to the user who passed the Login step. The application receives tokens for that PingOne user; its ID token has the PingOne user ID as `sub`.
- The application's ID token carried no `acr`, `amr` or `auth_time` claim in our test, so an application cannot read from the token alone that the Authsignal step ran. It relies on the policy assigned to it in PingOne.

### React demo app

`spa/` is a single-page React app that signs in with PingOne through the authorization code flow with PKCE (`oidc-client-ts`). It contains no Authsignal code: the Authsignal step is part of the PingOne policy.

1. In PingOne go to Applications > Applications and add a Single-Page application.
2. On the Configuration tab set the Redirect URI to `http://localhost:5173/callback` and the Signoff URL to `http://localhost:5173/`. Leave Response Type at Code, Grant Type at Authorization Code and PKCE Enforcement at S256_REQUIRED.
3. On the Resources tab add the `profile` and `email` scopes. On the Policies tab add the policy from the steps above. Enable the application.
4. Copy `spa/.env.example` to `spa/.env` and fill in the environment ID and the application's client ID.
5. Run it:

```bash
cd spa
npm install
npm run dev
```

Open `http://localhost:5173` and choose Sign in.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery document |
| `GET /oidc-provider/authorize` | Starts the Authsignal Flow. Requires `login_hint` and `state`. |
| `GET /oidc-provider/callback` | Return URL for the Authsignal hosted UI |
| `POST /oidc-provider/token` | Exchanges the code for an ID token (`client_secret_basic` or `client_secret_post`) |
| `GET /oidc-provider/userinfo` | Returns `sub` for a valid access token |
| `GET /oidc-provider/jwks` | Public signing key |

The ID token carries `sub`, `nonce`, `auth_time`, `amr` and `authsignal_verification_methods`. If the request included `acr_values`, the first value is echoed back as `acr`.

## Configuration

| Variable | Notes |
|---|---|
| `AUTHSIGNAL_SECRET`, `AUTHSIGNAL_TENANT_ID` | Server API secret and tenant ID |
| `AUTHSIGNAL_REGION` | `us`, `eu`, `au` or `ca` |
| `AUTHSIGNAL_FLOW_ACTION_CODE` | Flow action to run. Default `pingone-mfa`. |
| `APP_BASE_URL` | Public URL of this server. Also the token issuer. |
| `OIDC_PROVIDER_CLIENT_ID`, `OIDC_PROVIDER_CLIENT_SECRET` | Credentials PingOne uses at the token endpoint. The secret must be at least 32 bytes. |
| `OIDC_PROVIDER_REDIRECT_URIS` | Comma-separated callback URLs, matched exactly |
| `OIDC_PROVIDER_SIGNING_KEY_JWK` | Private RSA JWK for signing ID tokens. Required in production. |
| `TRUST_PROXY` | Set to `1` behind a tunnel or load balancer |
| `DAVINCI_ENVIRONMENT_ID`, `DAVINCI_API_KEY`, `DAVINCI_POLICY_ID` | DaVinci application the demo app signs in through. The demo app uses the widget when all three are set. |
| `DAVINCI_FLOW_ID` | Optional. Only accept signed responses from this flow. |
| `PINGONE_*` | Used only by the legacy demo app, but must still be present |

In development the signing key is generated once and kept in `.oidc-signing-key.json`, which is gitignored. PingOne caches the JWKS, so the key has to survive restarts.

## Tests

```bash
npm run typecheck
npm run test:e2e
```

`test:e2e` starts the server against a mock Authsignal API and runs the whole code flow, including the rejection cases: wrong client, unregistered redirect URI, bad PKCE verifier, replayed code, replayed callback, and a flow that finishes without a verification step.

To exercise the DaVinci wiring without a tenant, an authenticator or a one-time code, run the stand-in Authsignal, which approves every challenge, and point the server at it. Never do this on a deployed server.

```bash
node test/mock-authsignal.mjs
AUTHSIGNAL_API_URL=http://localhost:4621/v1 npm run dev
```

For a manual run against a real tenant without PingOne, add `http://localhost:3999/cb` to `OIDC_PROVIDER_REDIRECT_URIS` and start the stand-in relying party. It exchanges the code and prints the verified claims.

```bash
node --env-file=.env test/rp-stub.mjs
```

## Security notes

Redirect URIs are matched exactly against the configured list, and the server never redirects to an unknown client. Authorization codes last 60 seconds and work once. The Authsignal challenge token is verified server-side and Authsignal invalidates it on first use.

Each sign-in is bound to the browser that started it with a signed, HTTP-only cookie that lasts 30 minutes. A callback that arrives without that cookie, from another browser or after it has expired, sends the relying party an `access_denied` error and never a code.

Sessions, codes and access tokens are held in memory. Running more than one instance needs a shared store such as Redis.

## Legacy demo app

Without the `DAVINCI_*` variables the demo app falls back to its original mode: PingOne login, then the `/oidc/initiate` bridge. That mode uses Authsignal's classic actions and is documented in [docs/legacy-demo.md](docs/legacy-demo.md).
