/**
 * SAML Identity Provider Routes
 *
 * Exposes the bridge as a SAML 2.0 identity provider so that PingOne can use
 * it as an External Identity Provider step in a sign-on policy, after its own
 * password step (with "Pass user context to provider" enabled).
 *
 * The difference from the OIDC provider is who vouches for the user. With OIDC
 * the user arrives in `login_hint`, which anyone can put in a URL. Here the
 * user is the Subject of an AuthnRequest that PingOne signs, so the bridge
 * only starts a flow for a user PingOne itself sent.
 *
 * 1. PingOne  → GET|POST /saml/sso        (signed AuthnRequest, Subject = user)
 * 2. Bridge   → checks the signature, issuer, destination, age and replay
 * 3. Bridge   → PingOne users API (optional)         (first-time user: enrol the
 *                                                     email / mobile PingOne holds)
 * 4. Bridge   → POST Authsignal /v1/flows            (start the flow for that user)
 * 5. Browser  → Authsignal hosted UI                 (user completes the flow)
 * 6. Browser  → GET  /saml/callback?state=...&challenge_token=...
 * 7. Bridge   → POST Authsignal /v1/flows/verify     (single-use, server-side)
 * 8. Browser  → POST PingOne ACS                     (signed SAML Response)
 */

import { randomBytes } from "node:crypto";
import { Router, type Request, type Response } from "express";
import { config } from "../config.js";
import { AuthsignalApiError, startFlow, verifyFlow } from "../services/authsignal.js";
import { enrolFromDirectory } from "../services/directory-enrolment.js";
import {
  STATUS_AUTHN_FAILED,
  SamlRequestError,
  buildIdpMetadata,
  buildSignedErrorResponse,
  buildSignedResponse,
  decodeSamlRequest,
  parseAuthnRequest,
  verifyEmbeddedSignature,
  verifyRedirectSignature,
  type AuthnRequest,
  type SamlBinding,
} from "../services/saml.js";
import { generateState, timingSafeEqualStrings } from "../utils/crypto.js";
import { getQueryString } from "../utils/validation.js";

const router = Router();
const saml = config.saml;
const callbackUrl = `${config.app.baseUrl}/saml/callback`;

// ─── Stores (in memory; use Redis or similar when running more than one instance) ──

interface SamlSession {
  userId: string;
  nameIdFormat?: string;
  requestId: string;
  relayState?: string;
  authnContextClassRef?: string;
  createdAt: number;
}

const MAX_ENTRIES = 10_000;
const SESSION_TTL_MS = 30 * 60 * 1000;
// How old a request may be, and how far ahead PingOne's clock may run.
const REQUEST_MAX_AGE_MS = 5 * 60 * 1000;
const REQUEST_MAX_AHEAD_MS = 60 * 1000;
const TXN_COOKIE = "as_saml_txn";
const MAX_RELAY_STATE_LENGTH = 2048;
// Usernames, email addresses (including plus aliases) and UUIDs.
const NAME_ID_RE = /^[a-zA-Z0-9_.@+-]{1,128}$/;

const sessions = new Map<string, SamlSession>();
// Request IDs already used, kept for as long as the request would still pass the age check.
const seenRequests = new Map<string, { createdAt: number }>();

function sweep<T extends { createdAt: number }>(store: Map<string, T>, ttl: number): void {
  const now = Date.now();
  for (const [key, entry] of store) {
    if (now - entry.createdAt > ttl) store.delete(key);
  }
}

setInterval(() => {
  sweep(sessions, SESSION_TTL_MS);
  sweep(seenRequests, REQUEST_MAX_AGE_MS + REQUEST_MAX_AHEAD_MS);
}, 60 * 1000).unref();

// ─── Helpers ───────────────────────────────────────────────────────────────

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** HTTP-POST binding: a page that posts the Response to the service provider. */
function sendToServiceProvider(res: Response, responseXml: string, relayState: string | undefined): void {
  const nonce = randomBytes(16).toString("base64");
  // The form posts to the configured ACS URL, which then redirects onwards, so
  // this page does not restrict form-action. Everything else is closed.
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`
  );
  res.set("Cache-Control", "no-store");
  res.set("Pragma", "no-cache");

  const relayField =
    relayState === undefined ? "" : `<input type="hidden" name="RelayState" value="${escapeHtml(relayState)}">`;
  res
    .status(200)
    .type("html")
    .send(
      `<!doctype html><html><head><meta charset="utf-8"><title>Signing in</title></head><body>` +
        `<form id="saml" method="post" action="${escapeHtml(saml.spAcsUrl ?? "")}">` +
        `<input type="hidden" name="SAMLResponse" value="${Buffer.from(responseXml, "utf8").toString("base64")}">` +
        relayField +
        `<noscript><p>Continue to finish signing in.</p><button type="submit">Continue</button></noscript>` +
        `</form><script nonce="${nonce}">document.getElementById("saml").submit();</script></body></html>`
    );
}

function sendError(res: Response, session: SamlSession, message: string): void {
  console.warn(`SAML sign-in for request ${session.requestId} failed: ${message}`);
  sendToServiceProvider(
    res,
    buildSignedErrorResponse({
      issuer: saml.entityId,
      destination: saml.spAcsUrl ?? "",
      inResponseTo: session.requestId,
      statusCode: STATUS_AUTHN_FAILED,
      message,
      keys: { privateKey: saml.privateKey ?? "", certificate: saml.certificate ?? "" },
    }),
    session.relayState
  );
}

function reject(res: Response, reason: string): void {
  // The request could not be trusted, so nothing is sent to the service provider.
  console.warn(`SAML request rejected: ${reason}`);
  res.status(400).json({ error: "invalid_request", error_description: reason });
}

/** Checks that only make sense once the signature has been verified. */
function validateRequest(request: AuthnRequest): string | undefined {
  if (request.issuer !== saml.spEntityId) return "unknown service provider";
  if (request.destination && request.destination !== saml.ssoUrl) return "request was meant for another destination";
  if (request.acsUrl && request.acsUrl !== saml.spAcsUrl) return "response address is not the registered one";

  const issuedAt = Date.parse(request.issueInstant);
  const age = Date.now() - issuedAt;
  if (Number.isNaN(issuedAt) || age > REQUEST_MAX_AGE_MS || age < -REQUEST_MAX_AHEAD_MS) {
    return "request is too old or not yet valid";
  }

  // This provider only performs a second factor for a user PingOne has already
  // identified, so the user has to be inside the signed request.
  if (!request.subject) return "request does not name a user";
  if (!NAME_ID_RE.test(request.subject.nameId)) return "user identifier is not in an accepted form";

  return undefined;
}

// ─── GET /saml/metadata ────────────────────────────────────────────────────

router.get("/metadata", (_req: Request, res: Response) => {
  if (!saml.metadataEnabled || !saml.certificate) {
    res.status(404).json({ error: "Not found" });
    return;
  }
  res.set("Cache-Control", "public, max-age=300");
  res
    .type("application/samlmetadata+xml")
    .send(buildIdpMetadata({ entityId: saml.entityId, ssoUrl: saml.ssoUrl, certificate: saml.certificate }));
});

// ─── GET|POST /saml/sso ────────────────────────────────────────────────────

function handleSso(binding: SamlBinding) {
  return async (req: Request, res: Response): Promise<void> => {
    const source = ((binding === "redirect" ? req.query : req.body) ?? {}) as Record<string, unknown>;
    const samlRequest = source.SAMLRequest;
    const relayState = source.RelayState;

    // Repeated parameters arrive as arrays; a signed request has each one once.
    if (typeof samlRequest !== "string") {
      reject(res, "SAMLRequest is required");
      return;
    }
    if (relayState !== undefined && (typeof relayState !== "string" || relayState.length > MAX_RELAY_STATE_LENGTH)) {
      reject(res, "RelayState is not valid");
      return;
    }

    let request: AuthnRequest;
    try {
      const xml = decodeSamlRequest(samlRequest, binding);

      if (saml.logRequests) {
        // Development aid: shows exactly what the service provider sent.
        console.log(
          "SAML request received:",
          JSON.stringify({ binding, params: Object.keys(source), sigAlg: source.SigAlg, request: parseAuthnRequest(xml) })
        );
        console.log("SAML request XML:", xml);
      }

      if (!saml.enabled || !saml.spCertificate) {
        res.status(503).json({ error: "temporarily_unavailable", error_description: "SAML provider is not configured" });
        return;
      }

      if (binding === "redirect") {
        const sigAlg = source.SigAlg;
        const signature = source.Signature;
        const rawQuery = req.originalUrl.split("?")[1] ?? "";
        if (
          typeof sigAlg !== "string" ||
          typeof signature !== "string" ||
          !verifyRedirectSignature({ rawQuery, sigAlg, signature, certificate: saml.spCertificate })
        ) {
          reject(res, "request is not signed by the registered service provider");
          return;
        }
        request = parseAuthnRequest(xml);
      } else {
        // Read the request from the signed XML only, never from the document around it.
        const signedXml = verifyEmbeddedSignature(xml, saml.spCertificate);
        if (!signedXml) {
          reject(res, "request is not signed by the registered service provider");
          return;
        }
        request = parseAuthnRequest(signedXml);
      }
    } catch (error) {
      reject(res, error instanceof SamlRequestError ? error.message : "could not read the SAML request");
      return;
    }

    const problem = validateRequest(request);
    if (problem || !request.subject) {
      reject(res, problem ?? "request does not name a user");
      return;
    }

    // A signed request is good for one sign-in.
    if (seenRequests.has(request.id)) {
      reject(res, "request was already used");
      return;
    }
    if (sessions.size >= MAX_ENTRIES || seenRequests.size >= MAX_ENTRIES) {
      res.status(503).json({ error: "temporarily_unavailable" });
      return;
    }
    seenRequests.set(request.id, { createdAt: Date.now() });

    const session: SamlSession = {
      userId: request.subject.nameId,
      nameIdFormat: request.subject.format ?? request.nameIdPolicyFormat,
      requestId: request.id,
      relayState,
      authnContextClassRef: request.requestedAuthnContext,
      createdAt: Date.now(),
    };

    // The request is signed and unused, so PingOne vouches for this user. A
    // first-time user gets the contact PingOne holds enrolled before the flow
    // starts, so the flow only has to verify and the user never picks where
    // codes go. If that cannot be done the sign-in stops here, rather than
    // falling through to a flow that might let the user enrol their own.
    if (config.directoryLookup.enabled) {
      try {
        const enrolment = await enrolFromDirectory(session.userId);
        if (enrolment.outcome === "not_enrolled") {
          console.warn(`SAML request ${session.requestId}: nothing enrolled from PingOne (${enrolment.reason})`);
          sendError(res, session, "no verification method is set up for this user");
          return;
        }
        if (enrolment.outcome === "enrolled") {
          console.log(`SAML request ${session.requestId}: enrolled ${enrolment.methods.join(", ")} from PingOne`);
        }
      } catch (error) {
        console.error("SAML directory enrolment error:", (error as Error).message);
        sendError(res, session, "the verification step could not be prepared");
        return;
      }
    }

    try {
      const transactionId = generateState();
      const flowRedirectUrl = new URL(callbackUrl);
      flowRedirectUrl.searchParams.set("state", transactionId);

      const flow = await startFlow({
        actionCode: saml.flowActionCode,
        userId: session.userId,
        redirectUrl: flowRedirectUrl.toString(),
        ipAddress: req.ip,
        userAgent: req.headers["user-agent"],
      });

      sessions.set(transactionId, session);

      // Bind the transaction to this browser so a callback URL cannot be replayed elsewhere.
      res.cookie(TXN_COOKIE, transactionId, {
        signed: true,
        httpOnly: true,
        sameSite: "lax",
        secure: config.app.sessionCookieSecure,
        path: "/saml",
        maxAge: SESSION_TTL_MS,
      });

      res.redirect(flow.challengeUrl);
    } catch (error) {
      console.error("SAML sso error:", (error as Error).message);
      sendError(res, session, "the verification step could not be started");
    }
  };
}

router.get("/sso", handleSso("redirect"));
router.post("/sso", handleSso("post"));

// ─── GET /saml/callback (from the Authsignal hosted UI) ─────────────────────

router.get("/callback", async (req: Request, res: Response) => {
  const transactionId = getQueryString(req.query.state);
  const challengeToken = getQueryString(req.query.challenge_token);

  if (!transactionId) {
    res.status(400).json({ error: "invalid_request", error_description: "missing state" });
    return;
  }

  const session = sessions.get(transactionId);
  if (!session || Date.now() - session.createdAt > SESSION_TTL_MS) {
    sessions.delete(transactionId);
    res.status(400).json({ error: "invalid_request", error_description: "unknown or expired transaction" });
    return;
  }

  // The transaction must come back in the browser that started it. If it does
  // not, nothing is sent to the service provider and the transaction is left
  // untouched for the browser that owns it.
  const boundTransaction: unknown = req.signedCookies?.[TXN_COOKIE];
  if (typeof boundTransaction !== "string" || !timingSafeEqualStrings(boundTransaction, transactionId)) {
    console.warn("SAML callback rejected: not the browser that started the sign-in");
    res.status(400).json({
      error: "access_denied",
      error_description: "this sign-in was started in another browser or took too long; start it again",
    });
    return;
  }

  sessions.delete(transactionId);
  res.clearCookie(TXN_COOKIE, { path: "/saml" });

  if (!saml.enabled || !saml.privateKey || !saml.certificate || !saml.spAcsUrl || !saml.spEntityId) {
    res.status(503).json({ error: "temporarily_unavailable" });
    return;
  }

  if (!challengeToken) {
    sendError(res, session, "verification was not completed");
    return;
  }

  try {
    const result = await verifyFlow({ actionCode: saml.flowActionCode, challengeToken });

    if (result.action.state !== "CHALLENGE_SUCCEEDED") {
      sendError(res, session, "verification failed");
      return;
    }
    if (result.user?.userId && result.user.userId !== session.userId) {
      sendError(res, session, "user mismatch");
      return;
    }

    const verificationMethods = [
      ...new Set(
        (result.action.completedSteps ?? [])
          .map((step) => step.verificationMethod)
          .filter((method): method is string => typeof method === "string")
      ),
    ];
    if (verificationMethods.length === 0) {
      // The flow finished without the user proving anything; do not report it as MFA.
      sendError(res, session, "no verification step was completed");
      return;
    }

    const responseXml = buildSignedResponse({
      issuer: saml.entityId,
      destination: saml.spAcsUrl,
      audience: saml.spEntityId,
      inResponseTo: session.requestId,
      nameId: session.userId,
      nameIdFormat: session.nameIdFormat,
      authnContextClassRef: session.authnContextClassRef,
      attributes: { authsignal_verification_methods: verificationMethods },
      keys: { privateKey: saml.privateKey, certificate: saml.certificate },
    });
    if (saml.logRequests) console.log("SAML response XML:", responseXml);
    console.log(`SAML sign-in for request ${session.requestId} succeeded (${verificationMethods.join(", ")})`);
    sendToServiceProvider(res, responseXml, session.relayState);
  } catch (error) {
    console.error("SAML callback error:", (error as Error).message);
    // Authsignal rejects expired, reused or unfinished challenge tokens with a 4xx.
    const denied = error instanceof AuthsignalApiError && error.status >= 400 && error.status < 500;
    sendError(res, session, denied ? "verification could not be confirmed" : "the verification step failed");
  }
});

export default router;
