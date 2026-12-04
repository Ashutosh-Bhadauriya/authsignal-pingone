// End-to-end test of the SAML identity provider against a mock Authsignal Flows API.
// Run with: npm run test:saml
import { execFileSync, spawn } from "node:child_process";
import { createSign, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { deflateRawSync } from "node:zlib";
import assert from "node:assert/strict";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import xpath from "xpath";

const MOCK_PORT = 4631;
const APP_PORT = 4630;
const BASE = `http://localhost:${APP_PORT}`;
const SP_ENTITY_ID = "https://auth.pingone.com/test-sp";
const ACS_URL = "https://auth.pingone.com/test-env/saml20/sp/acs";
const ACTION = "pingone-mfa";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

const select = xpath.useNamespaces({
  samlp: "urn:oasis:names:tc:SAML:2.0:protocol",
  saml: "urn:oasis:names:tc:SAML:2.0:assertion",
  ds: "http://www.w3.org/2000/09/xmldsig#",
});

// ─── Keys: one pair for the service provider, one for us, one for an attacker ──
const dir = mkdtempSync(path.join(tmpdir(), "saml-e2e-"));
function keyPair(name) {
  const key = path.join(dir, `${name}-key.pem`);
  const cert = path.join(dir, `${name}-cert.pem`);
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-sha256", "-subj", `/CN=${name}`],
    { stdio: "ignore" }
  );
  return { key, cert, keyPem: readFileSync(key, "utf8"), certPem: readFileSync(cert, "utf8") };
}
const sp = keyPair("sp");
const idp = keyPair("idp");
const attacker = keyPair("attacker");

// ─── Mock Authsignal ─────────────────────────────────────────────────────────
const flows = new Map(); // challengeToken -> { userId, outcome, used }
let lastStart;
let starts = 0;
const mock = http.createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const body = raw ? JSON.parse(raw) : {};
    const send = (status, json) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(json));
    };
    if (req.url === "/v1/flows") {
      lastStart = body;
      starts += 1;
      const token = randomBytes(16).toString("hex");
      flows.set(token, { userId: body.user.userId, outcome: "pending" });
      return send(200, {
        challengeId: "c1",
        challengeToken: token,
        challengeUrl: `https://mfa.example.test/?challenge_token=${token}&redirect_url=${encodeURIComponent(body.redirectUrl)}`,
        action: { state: "CHALLENGE_REQUIRED" },
      });
    }
    if (req.url === "/v1/flows/verify") {
      const flow = flows.get(body.challengeToken);
      if (!flow || flow.used || body.actionCode !== ACTION) return send(400, { error: "invalid" });
      flow.used = true;
      if (flow.outcome === "success")
        return send(200, {
          challengeId: "c1",
          user: { userId: flow.userId },
          action: { state: "CHALLENGE_SUCCEEDED", completedSteps: [{ stepType: "VERIFICATION", verificationMethod: "EMAIL_OTP" }] },
        });
      if (flow.outcome === "otheruser")
        return send(200, {
          challengeId: "c1",
          user: { userId: "someone-else" },
          action: { state: "CHALLENGE_SUCCEEDED", completedSteps: [{ stepType: "VERIFICATION", verificationMethod: "EMAIL_OTP" }] },
        });
      return send(200, { challengeId: "c1", user: { userId: flow.userId }, action: { state: "CHALLENGE_FAILED" } });
    }
    send(404, {});
  });
});
await new Promise((r) => mock.listen(MOCK_PORT, r));

// ─── App under test ──────────────────────────────────────────────────────────
const app = spawn("npx", ["tsx", "src/server.ts"], {
  env: {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    DOTENV_CONFIG_PATH: "/dev/null",
    PORT: String(APP_PORT),
    APP_BASE_URL: BASE,
    SESSION_SECRET: randomBytes(32).toString("hex"),
    SESSION_COOKIE_SECURE: "false",
    AUTHSIGNAL_SECRET: "test-secret",
    AUTHSIGNAL_TENANT_ID: "test-tenant",
    AUTHSIGNAL_API_URL: `http://localhost:${MOCK_PORT}/v1`,
    AUTHSIGNAL_FLOW_ACTION_CODE: ACTION,
    PINGONE_ENVIRONMENT_ID: "test-env",
    PINGONE_CLIENT_ID: "unused",
    PINGONE_CLIENT_SECRET: "unused",
    SAML_IDP_CERT_PATH: idp.cert,
    SAML_IDP_PRIVATE_KEY_PATH: idp.key,
    SAML_SP_ENTITY_ID: SP_ENTITY_ID,
    SAML_SP_ACS_URL: ACS_URL,
    SAML_SP_SIGNING_CERT_PATH: sp.cert,
  },
  stdio: ["ignore", "pipe", "pipe"],
});
let appLog = "";
app.stdout.on("data", (d) => (appLog += d));
app.stderr.on("data", (d) => (appLog += d));

async function waitForApp() {
  for (let i = 0; i < 60; i++) {
    try {
      if ((await fetch(`${BASE}/health`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`app did not start:\n${appLog}`);
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
function authnRequest({
  id = `_${randomBytes(12).toString("hex")}`,
  issuer = SP_ENTITY_ID,
  subject = "alice@example.com",
  issueInstant = new Date().toISOString(),
  destination = `${BASE}/saml/sso`,
  acsUrl = ACS_URL,
} = {}) {
  const xml =
    `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="${id}" Version="2.0" IssueInstant="${issueInstant}" Destination="${destination}" AssertionConsumerServiceURL="${acsUrl}">` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    (subject ? `<saml:Subject><saml:NameID>${subject}</saml:NameID></saml:Subject>` : "") +
    `</samlp:AuthnRequest>`;
  return { id, xml };
}

/** HTTP-Redirect binding: deflate, base64, then sign the encoded query string. */
function redirectUrl(xml, { key = sp.keyPem, relayState = "relay-123", sign = true, sigAlg = RSA_SHA256 } = {}) {
  let query = `SAMLRequest=${encodeURIComponent(deflateRawSync(Buffer.from(xml)).toString("base64"))}`;
  if (relayState !== undefined) query += `&RelayState=${encodeURIComponent(relayState)}`;
  if (sign) {
    query += `&SigAlg=${encodeURIComponent(sigAlg)}`;
    const signature = createSign("RSA-SHA256").update(query).sign(key, "base64");
    query += `&Signature=${encodeURIComponent(signature)}`;
  }
  return `${BASE}/saml/sso?${query}`;
}

/** HTTP-POST binding: the signature sits inside the XML. */
function signedPostBody(xml, { key = sp.keyPem, cert = sp.certPem } = {}) {
  const signer = new SignedXml({
    privateKey: key,
    publicCert: cert,
    signatureAlgorithm: RSA_SHA256,
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
  });
  signer.addReference({
    xpath: "/*[local-name(.)='AuthnRequest']",
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
    transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"],
  });
  signer.computeSignature(xml, {
    prefix: "ds",
    location: { reference: "/*[local-name(.)='AuthnRequest']/*[local-name(.)='Issuer']", action: "after" },
  });
  return signer.getSignedXml();
}

const get = (url, headers = {}) => fetch(url, { redirect: "manual", headers });
const cookieOf = (res) => (res.headers.get("set-cookie") ?? "").split(";")[0];

/** Starts a sign-in and returns what the browser would carry to the hosted page. */
async function start(options = {}, requestOptions = {}) {
  const request = authnRequest(requestOptions);
  const res = await get(redirectUrl(request.xml, options));
  assert.equal(res.status, 302, `expected a redirect to the hosted page, got ${res.status}: ${await res.text()}`);
  const challenge = new URL(res.headers.get("location"));
  return {
    request,
    cookie: cookieOf(res),
    token: challenge.searchParams.get("challenge_token"),
    callback: challenge.searchParams.get("redirect_url"),
  };
}

async function finish(session, outcome, { cookie = session.cookie } = {}) {
  flows.get(session.token).outcome = outcome;
  return get(`${session.callback}&challenge_token=${session.token}`, cookie ? { Cookie: cookie } : {});
}

/** Pulls SAMLResponse and RelayState out of the auto-submitting form. */
function readForm(html) {
  const action = /<form[^>]*action="([^"]+)"/.exec(html)?.[1];
  const field = (name) => new RegExp(`name="${name}" value="([^"]*)"`).exec(html)?.[1];
  const encoded = field("SAMLResponse");
  return {
    action: action?.replace(/&amp;/g, "&"),
    relayState: field("RelayState"),
    xml: encoded ? Buffer.from(encoded, "base64").toString("utf8") : undefined,
  };
}

/** Verifies a signature the way a service provider would, against our certificate only. */
function verifySigned(xml, expression) {
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const signatureNode = select(`${expression}/ds:Signature`, doc, true);
  assert.ok(signatureNode, `no signature at ${expression}`);
  const verifier = new SignedXml({ publicCert: idp.certPem, getCertFromKeyInfo: () => null });
  verifier.loadSignature(signatureNode);
  assert.ok(verifier.checkSignature(xml), `signature at ${expression} does not verify`);
  const signed = verifier.getSignedReferences();
  assert.equal(signed.length, 1);
  return new DOMParser().parseFromString(signed[0], "text/xml");
}

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  ok  ${name}`);
  } catch (error) {
    console.error(`FAIL  ${name}\n${error.stack}`);
    process.exitCode = 1;
  }
}

// ─── Tests ───────────────────────────────────────────────────────────────────
try {
  await waitForApp();

  await test("metadata advertises the SSO endpoint and our certificate", async () => {
    const res = await fetch(`${BASE}/saml/metadata`);
    assert.equal(res.status, 200);
    const xml = await res.text();
    assert.match(xml, new RegExp(`entityID="${BASE}/saml/metadata"`));
    assert.match(xml, new RegExp(`Location="${BASE}/saml/sso"`));
    assert.match(xml, /WantAuthnRequestsSigned="true"/);
    assert.ok(xml.includes(idp.certPem.replace(/-----[A-Z ]+-----|\s/g, "")));
  });

  await test("a signed request starts the flow for the user inside it", async () => {
    const session = await start();
    assert.equal(lastStart.user.userId, "alice@example.com");
    assert.equal(lastStart.actionCode, ACTION);
    assert.ok(session.callback.startsWith(`${BASE}/saml/callback?state=`));
    assert.match(session.cookie, /^as_saml_txn=/);
  });

  await test("an unsigned request is refused and starts nothing", async () => {
    const before = starts;
    const res = await get(redirectUrl(authnRequest().xml, { sign: false }));
    assert.equal(res.status, 400);
    assert.equal(starts, before);
  });

  await test("a request signed with another key is refused", async () => {
    const before = starts;
    const res = await get(redirectUrl(authnRequest().xml, { key: attacker.keyPem }));
    assert.equal(res.status, 400);
    assert.equal(starts, before);
  });

  await test("changing the user after signing breaks the signature", async () => {
    const before = starts;
    const signedUrl = new URL(redirectUrl(authnRequest({ subject: "mallory@example.com" }).xml));
    const forged = deflateRawSync(Buffer.from(authnRequest({ subject: "alice@example.com" }).xml)).toString("base64");
    const query = signedUrl.search.slice(1).replace(/SAMLRequest=[^&]+/, `SAMLRequest=${encodeURIComponent(forged)}`);
    const res = await get(`${BASE}/saml/sso?${query}`);
    assert.equal(res.status, 400);
    assert.equal(starts, before);
  });

  await test("changing RelayState after signing breaks the signature", async () => {
    const url = redirectUrl(authnRequest().xml).replace("RelayState=relay-123", "RelayState=relay-999");
    assert.equal((await get(url)).status, 400);
  });

  await test("a SHA-1 signature algorithm is refused", async () => {
    const url = redirectUrl(authnRequest().xml, { sigAlg: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" });
    assert.equal((await get(url)).status, 400);
  });

  await test("a signed request that names no user is refused", async () => {
    const before = starts;
    const res = await get(redirectUrl(authnRequest({ subject: "" }).xml));
    assert.equal(res.status, 400);
    assert.equal(starts, before);
  });

  await test("a request from another service provider is refused", async () => {
    const res = await get(redirectUrl(authnRequest({ issuer: "https://evil.example.test" }).xml));
    assert.equal(res.status, 400);
  });

  await test("a request that asks for another response address is refused", async () => {
    const res = await get(redirectUrl(authnRequest({ acsUrl: "https://evil.example.test/acs" }).xml));
    assert.equal(res.status, 400);
  });

  await test("a request meant for another identity provider is refused", async () => {
    const res = await get(redirectUrl(authnRequest({ destination: "https://other.example.test/sso" }).xml));
    assert.equal(res.status, 400);
  });

  await test("a stale request is refused", async () => {
    const old = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    assert.equal((await get(redirectUrl(authnRequest({ issueInstant: old }).xml))).status, 400);
  });

  await test("the same signed request cannot be used twice", async () => {
    const url = redirectUrl(authnRequest().xml);
    assert.equal((await get(url)).status, 302);
    assert.equal((await get(url)).status, 400);
  });

  await test("a DTD in the request is refused", async () => {
    const xml = `<!DOCTYPE x [<!ENTITY e "x">]>${authnRequest().xml}`;
    assert.equal((await get(redirectUrl(xml))).status, 400);
  });

  await test("success posts a signed response for that user back to the service provider", async () => {
    const session = await start();
    const res = await finish(session, "success");
    assert.equal(res.status, 200);
    const form = readForm(await res.text());
    assert.equal(form.action, ACS_URL);
    assert.equal(form.relayState, "relay-123");

    const response = verifySigned(form.xml, "/samlp:Response");
    const root = response.documentElement;
    assert.equal(root.getAttribute("InResponseTo"), session.request.id);
    assert.equal(root.getAttribute("Destination"), ACS_URL);
    assert.equal(select("string(/samlp:Response/samlp:Status/samlp:StatusCode/@Value)", response), "urn:oasis:names:tc:SAML:2.0:status:Success");

    const assertion = verifySigned(form.xml, "/samlp:Response/saml:Assertion");
    const value = (expression) => select(`string(${expression})`, assertion);
    assert.equal(value("/saml:Assertion/saml:Issuer"), `${BASE}/saml/metadata`);
    assert.equal(value("/saml:Assertion/saml:Subject/saml:NameID"), "alice@example.com");
    assert.equal(value("/saml:Assertion/saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@InResponseTo"), session.request.id);
    assert.equal(value("/saml:Assertion/saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@Recipient"), ACS_URL);
    assert.equal(value("/saml:Assertion/saml:Conditions/saml:AudienceRestriction/saml:Audience"), SP_ENTITY_ID);
    assert.equal(value("/saml:Assertion/saml:AttributeStatement/saml:Attribute[@Name='authsignal_verification_methods']/saml:AttributeValue"), "EMAIL_OTP");
    const expires = Date.parse(value("/saml:Assertion/saml:Conditions/@NotOnOrAfter"));
    assert.ok(expires > Date.now() && expires < Date.now() + 6 * 60 * 1000);
  });

  await test("the HTTP-POST binding works with a signature inside the XML", async () => {
    const request = authnRequest({ subject: "bob@example.com" });
    const body = new URLSearchParams({
      SAMLRequest: Buffer.from(signedPostBody(request.xml)).toString("base64"),
      RelayState: "post-relay",
    });
    const res = await fetch(`${BASE}/saml/sso`, { method: "POST", body, redirect: "manual" });
    assert.equal(res.status, 302, await res.text());
    assert.equal(lastStart.user.userId, "bob@example.com");
  });

  await test("the HTTP-POST binding refuses a signature from another key", async () => {
    const request = authnRequest();
    const body = new URLSearchParams({
      SAMLRequest: Buffer.from(signedPostBody(request.xml, { key: attacker.keyPem, cert: attacker.certPem })).toString("base64"),
    });
    const res = await fetch(`${BASE}/saml/sso`, { method: "POST", body, redirect: "manual" });
    assert.equal(res.status, 400);
  });

  await test("the HTTP-POST binding ignores a user added outside the signed part", async () => {
    // Signature wrapping: keep the signed request, wrap it in a forged one.
    const signed = signedPostBody(authnRequest({ subject: "mallory@example.com" }).xml);
    const forged = authnRequest({ subject: "alice@example.com" }).xml.replace(
      "</samlp:AuthnRequest>",
      `<samlp:Extensions>${signed}</samlp:Extensions></samlp:AuthnRequest>`
    );
    const before = starts;
    const body = new URLSearchParams({ SAMLRequest: Buffer.from(forged).toString("base64") });
    const res = await fetch(`${BASE}/saml/sso`, { method: "POST", body, redirect: "manual" });
    assert.equal(res.status, 400);
    assert.equal(starts, before);
  });

  await test("a failed challenge sends a signed error and no assertion", async () => {
    const session = await start();
    const res = await finish(session, "failed");
    assert.equal(res.status, 200);
    const form = readForm(await res.text());
    assert.equal(form.action, ACS_URL);
    const response = verifySigned(form.xml, "/samlp:Response");
    assert.equal(select("string(/samlp:Response/samlp:Status/samlp:StatusCode/@Value)", response), "urn:oasis:names:tc:SAML:2.0:status:Responder");
    assert.equal(select("count(//saml:Assertion)", response), 0);
  });

  await test("a challenge completed by another user sends an error", async () => {
    const session = await start();
    const form = readForm(await (await finish(session, "otheruser")).text());
    const response = verifySigned(form.xml, "/samlp:Response");
    assert.equal(select("count(//saml:Assertion)", response), 0);
  });

  await test("the callback only works in the browser that started the sign-in", async () => {
    const session = await start();
    const res = await finish(session, "success", { cookie: "" });
    assert.equal(res.status, 400);
    assert.ok(!(await res.text()).includes("SAMLResponse"));
    // The owner can still finish.
    assert.equal((await finish(session, "success")).status, 200);
  });

  await test("a finished sign-in cannot be replayed", async () => {
    const session = await start();
    assert.equal((await finish(session, "success")).status, 200);
    const again = await get(`${session.callback}&challenge_token=${session.token}`, { Cookie: session.cookie });
    assert.equal(again.status, 400);
  });

  console.log(`\n${passed} passed${process.exitCode ? ", some failed" : ""}`);
} finally {
  app.kill();
  mock.close();
  rmSync(dir, { recursive: true, force: true });
}
