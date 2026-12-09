# Authsignal + PingOne integration

This server adds Authsignal MFA to PingOne and PingOne DaVinci. It is a small OpenID Connect provider: PingOne redirects the user to it after the first factor, it runs an Authsignal Flow, and it returns a signed ID token that says the user passed.

PingOne stays the identity provider. The customer's application does not change and never talks to Authsignal.

The same step is also available over SAML. There PingOne signs the request that names the user, which closes a gap the OpenID Connect path has. See [PingOne SAML setup](#pingone-saml-setup-signed-requests).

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

The SAML path works end to end against the same PingOne environment and Authsignal tenant: PingOne checks the password, sends a signed request that names the user, Authsignal verifies by email OTP, and PingOne accepts the signed response and completes the policy. That run started from a hand-built authorize URL for the React app's client, not from the app's own Sign in button.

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

## PingOne SAML setup (signed requests)

On the OpenID Connect path the user arrives in `login_hint`, and nothing signs that value. Anyone who knows the client ID and PingOne's callback URL can open `/oidc-provider/authorize` with another person's username. If that person has no authenticator yet, the flow offers enrolment and the attacker enrols their own. PKCE does not help: it protects the code exchange, not who starts the request.

Over SAML the user is the `Subject` of an `AuthnRequest` that PingOne signs with its own key. The server checks that signature against PingOne's certificate before it starts a flow, so it only ever challenges or enrols a user that PingOne sent.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as PingOne
    participant S as This server
    participant A as Authsignal

    B->>P: Sign in (username + password)
    P-->>B: 302 /saml/sso?SAMLRequest=...&SigAlg=...&Signature=...
    B->>S: GET /saml/sso
    Note over S: Verify PingOne's signature, issuer,<br/>destination, age and single use
    S->>A: POST /v1/flows (user = Subject of the request)
    A-->>S: challengeUrl
    S-->>B: 302 challengeUrl
    B->>A: User enrolls or verifies in the hosted UI
    A-->>B: 302 /saml/callback?state=...&challenge_token=...
    B->>S: GET /saml/callback
    S->>A: POST /v1/flows/verify (single use)
    S-->>B: Page that posts a signed SAMLResponse
    B->>P: POST ACS (SAMLResponse, RelayState)
```

### Set up

1. Create the server's signing key and certificate: `npm run saml:cert`. This writes `.saml-idp-key.pem` and `.saml-idp-cert.pem`, both gitignored.
2. In PingOne go to Integrations > External IdPs, add a provider and choose SAML.
3. On the Configure PingOne Connection step, pick a Signing Certificate, leave the algorithm at RSA_SHA256 and tick Enable Signed Authentication Request. If the list only offers None, the environment has no valid signing key: add one under Settings > Certificates & Key Pairs with usage Signing.
4. Copy the PingOne (SP) Entity ID and the ACS Endpoint from that step into `SAML_SP_ENTITY_ID` and `SAML_SP_ACS_URL`.
5. On the Configure IDP Connection step choose Import from URL and enter `{APP_BASE_URL}/saml/metadata`. PingOne fills in the SSO endpoint, the entity ID and the verification certificate. Leave SSO Binding at HTTP Redirect.
6. Leave the attribute mapping at its default (Username from `samlAssertion.subject`) and save.
7. Save PingOne's signing certificate as `.saml-sp-cert.pem` and point `SAML_SP_SIGNING_CERT_PATH` at it. It is the signing certificate in `https://auth.pingone.com/<envId>/saml20/sp/metadata/<provider ID>`, or the Download Signing Certificate button in step 3. Restart the server.
8. Go to Authentication > Authentication and add a policy: first step Login, second step External Identity Provider with the new provider. Turn on "Pass user context to provider".
9. Assign the policy to an application on its Policies tab. An application can hold several policies; `acr_values=<policy name>` on the authorize request picks one, and PingOne refuses a policy that is not assigned to the application.

### What the server checks before it starts a flow

- The request is signed by the configured service provider certificate. A certificate that arrives inside the request is never used. SHA-1 signatures are refused.
- The issuer is the configured service provider, the destination is this server, and the response address is the registered ACS URL.
- The request is at most five minutes old and its ID has not been used before.
- The request names a user. A signed request with no `Subject` is refused, because this server only performs a second factor.

A request that fails any of these gets a plain 400 and nothing is sent to PingOne. Once a request has passed, a failure later in the sign-in goes back to PingOne as a signed error response with no assertion.

### What the first live run showed

- PingOne sends the request on the HTTP-Redirect binding, signed with RSA-SHA256 in the query string (`SigAlg` and `Signature`), not inside the XML.
- With "Pass user context to provider" on, the request carries the PingOne username as `Subject/NameID` with no format, plus `Destination` and `AssertionConsumerServiceURL`.
- The same request with another username, sent unsigned, with a random signature, or signed with a different key, is refused with a 400.
- PingOne accepted the signed response. Its audit log shows the SAML identity linked to the user who passed the Login step (Account Linked), a session created, and the flow completed with the policy. The application then received its redirect from PingOne as usual.
- The very first attempt ended differently: after the Authsignal step PingOne deleted the session and asked for the password again. The server did not log outcomes at that point, so the cause is not known. The next attempt, with the same configuration, completed.

### First-time users: enrol the contact PingOne holds

Without this, a user who has no authenticator yet needs an Enrollment step in the flow, and that step lets them type any email or phone number. To send codes only to the contact PingOne holds, set `PINGONE_LOOKUP_CLIENT_ID` and `PINGONE_LOOKUP_CLIENT_SECRET`. The server then does this after it has checked the signed request and before it starts the flow:

1. It asks Authsignal for the user's authenticators. A user who has any goes straight to the flow, with no call to PingOne.
2. For a user with none, it reads the user from PingOne (`GET /environments/{envId}/users?filter=username eq "…"`) with a worker application's client credentials.
3. It enrols the email, the mobile number, or both (`PINGONE_LOOKUP_ENROL`) in Authsignal as already verified. No code is sent at this point.
4. It starts the flow. The flow needs only a Verification step, and the code goes to the contact from PingOne.

If PingOne has no such user, the user is disabled, there is no usable contact, or PingOne cannot be reached, the sign-in ends with a signed error response and no flow is started. It does not fall through to a flow that could let the user enrol a contact of their own.

Set up:

- In PingOne add a Worker application with the Client Credentials grant and Client Secret Basic, and give it the Identity Data Read Only role on the environment that holds the users.
- The Authsignal flow is Start > Verification > Complete. Leave out the Enrollment step.
- Mobile numbers are enrolled only if they reduce to E.164 (`+14155550100`; PingOne's `+1.4155550100` is accepted).
- `PINGONE_LOOKUP_REQUIRE_VERIFIED_EMAIL=true` enrols an email only when PingOne reports `emailVerified: true`. PingOne sets that flag only after its own email verification, so users created by an administrator or an import usually do not have it.

Tested live with a PingOne user who had no authenticator: the React app sent the user to PingOne, PingOne checked the password and sent the signed request, the server read the user's email from PingOne and enrolled it about three seconds later, the hosted page opened on the email code with no method picker or email field, and PingOne returned the user to the app. The same run with `PINGONE_LOOKUP_ENROL=email,sms` and a mobile number on the PingOne user enrolled both, the hosted page offered the two methods, and the sign-in completed with the SMS code. A returning user signed in with no PingOne call. Run against the real PingOne API with a locally signed request, a username PingOne does not have, a wrong worker secret, an unverified email with `PINGONE_LOOKUP_REQUIRE_VERIFIED_EMAIL=true`, and SMS-only for a user with no mobile number each ended in a signed error with nothing enrolled.

This runs only on the SAML path, where PingOne has signed the request that names the user. The contact is trusted because PingOne holds it; the user still has to enter a code sent to it before PingOne gets a success response.

### One condition on the guarantee

The signature proves that PingOne sent this user. It proves the user passed the password step only if the provider is used as a step after Login. PingOne's documentation says a `login_hint` on the authorize request is copied into the SAML request's subject when a provider is reached from the sign-on page, and we have not tested that case. So do not also offer this provider as a button on the login step or through identifier-first discovery.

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

| Path | Purpose |
|---|---|
| `GET /saml/metadata` | Identity provider metadata: entity ID, SSO endpoint and signing certificate |
| `GET /saml/sso`, `POST /saml/sso` | Receives the signed `AuthnRequest` (HTTP-Redirect or HTTP-POST binding) and starts the Authsignal Flow |
| `GET /saml/callback` | Return URL for the Authsignal hosted UI. Posts the signed `SAMLResponse` to the ACS URL. |

The assertion carries the user as `NameID`, the request ID as `InResponseTo`, the service provider as the audience, a five-minute lifetime and an `authsignal_verification_methods` attribute. The assertion and the response are both signed with RSA-SHA256.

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
| `SAML_IDP_CERT_PATH`, `SAML_IDP_PRIVATE_KEY_PATH` | This server's SAML signing certificate and key. Default to the files `npm run saml:cert` creates. `SAML_IDP_CERT` and `SAML_IDP_PRIVATE_KEY` take the PEM inline instead. |
| `SAML_SP_ENTITY_ID`, `SAML_SP_ACS_URL` | PingOne's entity ID and ACS endpoint, from the External IdP |
| `SAML_SP_SIGNING_CERT_PATH` | Certificate PingOne signs requests with. `SAML_SP_SIGNING_CERT` takes the PEM inline. |
| `SAML_LOG_REQUESTS` | `true` logs each `AuthnRequest` and response. For development: the log names the user. |
| `PINGONE_LOOKUP_CLIENT_ID`, `PINGONE_LOOKUP_CLIENT_SECRET` | Optional. PingOne worker application that can read users. Setting both turns on first-time enrolment from PingOne on the SAML path. |
| `PINGONE_LOOKUP_ENVIRONMENT_ID` | Environment that holds the users. Defaults to `PINGONE_ENVIRONMENT_ID`. |
| `PINGONE_LOOKUP_ENROL` | `email` (default), `sms` or `email,sms` |
| `PINGONE_LOOKUP_REQUIRE_VERIFIED_EMAIL` | `true` enrols an email only if PingOne has verified it. Default `false`. |
| `TRUST_PROXY` | Set to `1` behind a tunnel or load balancer |
| `DAVINCI_ENVIRONMENT_ID`, `DAVINCI_API_KEY`, `DAVINCI_POLICY_ID` | DaVinci application the demo app signs in through. The demo app uses the widget when all three are set. |
| `DAVINCI_FLOW_ID` | Optional. Only accept signed responses from this flow. |
| `PINGONE_*` | Used only by the legacy demo app, but must still be present |

In development the signing key is generated once and kept in `.oidc-signing-key.json`, which is gitignored. PingOne caches the JWKS, so the key has to survive restarts.

## Tests

```bash
npm run typecheck
npm run test:e2e
npm run test:saml
```

`test:e2e` starts the server against a mock Authsignal API and runs the whole code flow, including the rejection cases: wrong client, unregistered redirect URI, bad PKCE verifier, replayed code, replayed callback, and a flow that finishes without a verification step.

`test:saml` does the same for the SAML path with throwaway keys. It covers both bindings and the rejection cases: unsigned request, wrong key, user or RelayState changed after signing, SHA-1, no user, wrong issuer, wrong destination, wrong response address, stale request, replayed request, a DTD, signature wrapping, a failed challenge, a challenge completed by another user, and a callback from another browser. A second server instance with the PingOne lookup switched on runs against a stand-in users API: a first-time user is enrolled before the flow starts, a returning user causes no PingOne call, and a missing or disabled user, an unusable contact, a PingOne outage and a forged request all end without an enrolment.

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

On the OpenID Connect path the user in `login_hint` is not authenticated by anything, so a request for a user with no authenticator can be started by anyone. Use the SAML path where that matters, or do not let the Authsignal flow enrol on this path.

Sessions, codes, access tokens and used SAML request IDs are held in memory. Running more than one instance needs a shared store such as Redis.

## Legacy demo app

Without the `DAVINCI_*` variables the demo app falls back to its original mode: PingOne login, then the `/oidc/initiate` bridge. That mode uses Authsignal's classic actions and is documented in [docs/legacy-demo.md](docs/legacy-demo.md).
