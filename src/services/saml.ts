/**
 * SAML 2.0 helpers for the identity provider side of Web Browser SSO.
 *
 * Only what the bridge needs:
 *
 * - read an AuthnRequest from the HTTP-Redirect or HTTP-POST binding,
 * - check that the service provider signed it,
 * - build a signed Response for the HTTP-POST binding.
 *
 * Nothing here trusts a certificate that arrives inside a message. Signatures
 * are only ever checked against the certificate from configuration.
 */

import { createVerify, randomBytes } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import xpath from "xpath";

const NAMESPACES = {
  samlp: "urn:oasis:names:tc:SAML:2.0:protocol",
  saml: "urn:oasis:names:tc:SAML:2.0:assertion",
  ds: "http://www.w3.org/2000/09/xmldsig#",
};

const select = xpath.useNamespaces(NAMESPACES);

// A signed AuthnRequest with an embedded certificate is a few kilobytes.
const MAX_REQUEST_XML_BYTES = 64 * 1024;

const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const EXCLUSIVE_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED_SIGNATURE = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

// SHA-1 signatures are refused.
const SIGNATURE_ALGORITHMS: Record<string, string> = {
  [RSA_SHA256]: "RSA-SHA256",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": "RSA-SHA384",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": "RSA-SHA512",
};

export const NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
export const AUTHN_CONTEXT_UNSPECIFIED = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";
export const STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
export const STATUS_RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";
export const STATUS_AUTHN_FAILED = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";

export type SamlBinding = "redirect" | "post";

export interface AuthnRequest {
  id: string;
  issuer: string;
  issueInstant: string;
  destination?: string;
  acsUrl?: string;
  protocolBinding?: string;
  forceAuthn: boolean;
  nameIdPolicyFormat?: string;
  /** First authentication context class the service provider asked for, if any. */
  requestedAuthnContext?: string;
  /** The user the service provider is asking us to authenticate, if it named one. */
  subject?: { nameId: string; format?: string };
  /** True when the XML itself carries a ds:Signature (HTTP-POST binding). */
  hasEmbeddedSignature: boolean;
}

export class SamlRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SamlRequestError";
  }
}

// ─── Reading an AuthnRequest ───────────────────────────────────────────────

/** Turns the SAMLRequest parameter back into XML. */
export function decodeSamlRequest(value: string, binding: SamlBinding): string {
  const raw = Buffer.from(value, "base64");
  if (raw.length === 0) throw new SamlRequestError("SAMLRequest is empty");

  let xml: Buffer;
  if (binding === "redirect") {
    try {
      xml = inflateRawSync(raw, { maxOutputLength: MAX_REQUEST_XML_BYTES });
    } catch {
      throw new SamlRequestError("SAMLRequest could not be inflated");
    }
  } else {
    xml = raw;
  }

  if (xml.length > MAX_REQUEST_XML_BYTES) throw new SamlRequestError("SAMLRequest is too large");
  return xml.toString("utf8");
}

function parseXml(xml: string) {
  // No DTDs: they are never needed in SAML and are how entity attacks get in.
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new SamlRequestError("DTDs are not allowed");

  const errors: string[] = [];
  const doc = new DOMParser({
    onError: (level, message) => {
      if (level !== "warning") errors.push(message);
    },
  }).parseFromString(xml, "text/xml");
  if (errors.length > 0 || !doc.documentElement) throw new SamlRequestError("SAMLRequest is not valid XML");
  return doc;
}

function attribute(node: Node, name: string): string | undefined {
  const value = (node as unknown as Element).getAttribute(name);
  return value ? value : undefined;
}

function text(node: Node, expression: string): string | undefined {
  const match = select(expression, node, true) as Node | null | undefined;
  const value = match?.textContent?.trim();
  return value ? value : undefined;
}

export function parseAuthnRequest(xml: string): AuthnRequest {
  const doc = parseXml(xml);
  const root = doc.documentElement as unknown as Node;

  const rootElement = root as unknown as Element;
  if (rootElement.localName !== "AuthnRequest" || rootElement.namespaceURI !== NAMESPACES.samlp) {
    throw new SamlRequestError("Expected a samlp:AuthnRequest");
  }

  const id = attribute(root, "ID");
  const issueInstant = attribute(root, "IssueInstant");
  const issuer = text(root, "./saml:Issuer");
  if (!id || !issueInstant || !issuer) {
    throw new SamlRequestError("AuthnRequest is missing ID, IssueInstant or Issuer");
  }

  const nameIdNode = select("./saml:Subject/saml:NameID", root, true) as Node | null | undefined;
  const nameId = nameIdNode?.textContent?.trim();
  const nameIdPolicy = select("./samlp:NameIDPolicy", root, true) as Node | null | undefined;

  return {
    id,
    issuer,
    issueInstant,
    destination: attribute(root, "Destination"),
    acsUrl: attribute(root, "AssertionConsumerServiceURL"),
    protocolBinding: attribute(root, "ProtocolBinding"),
    forceAuthn: attribute(root, "ForceAuthn") === "true",
    nameIdPolicyFormat: nameIdPolicy ? attribute(nameIdPolicy, "Format") : undefined,
    requestedAuthnContext: text(root, "./samlp:RequestedAuthnContext/saml:AuthnContextClassRef"),
    subject: nameIdNode && nameId ? { nameId, format: attribute(nameIdNode, "Format") } : undefined,
    hasEmbeddedSignature: Boolean(select("./ds:Signature", root, true)),
  };
}

// ─── Checking the service provider's signature ─────────────────────────────

/** Finds a query parameter's value exactly as it was sent, without decoding it. */
function rawQueryValue(rawQuery: string, name: string): string | undefined {
  for (const pair of rawQuery.split("&")) {
    const separator = pair.indexOf("=");
    const key = separator === -1 ? pair : pair.slice(0, separator);
    if (key === name) return separator === -1 ? "" : pair.slice(separator + 1);
  }
  return undefined;
}

/**
 * HTTP-Redirect binding: the signature is not in the XML. It covers the query
 * string `SAMLRequest=…&RelayState=…&SigAlg=…`, with the values still
 * URL-encoded exactly as they were sent (SAML Bindings 3.4.4.1).
 */
export function verifyRedirectSignature(params: {
  rawQuery: string;
  sigAlg: string;
  signature: string;
  certificate: string;
}): boolean {
  const algorithm = SIGNATURE_ALGORITHMS[params.sigAlg];
  if (!algorithm) return false;

  const samlRequest = rawQueryValue(params.rawQuery, "SAMLRequest");
  const relayState = rawQueryValue(params.rawQuery, "RelayState");
  const sigAlg = rawQueryValue(params.rawQuery, "SigAlg");
  if (samlRequest === undefined || sigAlg === undefined) return false;

  const signed = [
    `SAMLRequest=${samlRequest}`,
    relayState === undefined ? undefined : `RelayState=${relayState}`,
    `SigAlg=${sigAlg}`,
  ]
    .filter((part): part is string => part !== undefined)
    .join("&");

  try {
    return createVerify(algorithm).update(signed).verify(params.certificate, params.signature, "base64");
  } catch {
    return false;
  }
}

/**
 * HTTP-POST binding: the signature is inside the XML. Returns the exact XML
 * the signature covers, or undefined when the signature does not check out.
 * Callers must read the request from the returned XML only, so that nothing
 * outside the signed part can influence them.
 */
export function verifyEmbeddedSignature(xml: string, certificate: string): string | undefined {
  const doc = parseXml(xml);
  const root = doc.documentElement as unknown as Node;
  const signatureNode = select("./ds:Signature", root, true) as Node | null | undefined;
  if (!signatureNode) return undefined;

  const verifier = new SignedXml({ publicCert: certificate, getCertFromKeyInfo: () => null });
  try {
    verifier.loadSignature(signatureNode);
    if (!verifier.signatureAlgorithm || !SIGNATURE_ALGORITHMS[verifier.signatureAlgorithm]) return undefined;
    if (!verifier.checkSignature(xml)) return undefined;
  } catch {
    return undefined;
  }

  const signed = verifier.getSignedReferences();
  return signed.length === 1 ? signed[0] : undefined;
}

// ─── Building a Response ───────────────────────────────────────────────────

/** Strips the PEM armour so the certificate can go inside ds:X509Certificate. */
export function certificateBody(pem: string): string {
  return pem
    .replace(/-----BEGIN CERTIFICATE-----/, "")
    .replace(/-----END CERTIFICATE-----/, "")
    .replace(/\s+/g, "");
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function newId(): string {
  // xs:ID values cannot start with a digit.
  return `_${randomBytes(16).toString("hex")}`;
}

function instant(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function sign(xml: string, element: "Response" | "Assertion", keys: SigningKeys): string {
  const target =
    element === "Response"
      ? "/*[local-name(.)='Response']"
      : "/*[local-name(.)='Response']/*[local-name(.)='Assertion']";

  const signer = new SignedXml({
    privateKey: keys.privateKey,
    publicCert: keys.certificate,
    signatureAlgorithm: RSA_SHA256,
    canonicalizationAlgorithm: EXCLUSIVE_C14N,
  });
  signer.addReference({
    xpath: target,
    digestAlgorithm: SHA256,
    transforms: [ENVELOPED_SIGNATURE, EXCLUSIVE_C14N],
  });
  // The schema wants the signature straight after the Issuer.
  signer.computeSignature(xml, {
    prefix: "ds",
    location: { reference: `${target}/*[local-name(.)='Issuer']`, action: "after" },
  });
  return signer.getSignedXml();
}

export interface SigningKeys {
  privateKey: string;
  certificate: string;
}

const ASSERTION_LIFETIME_MS = 5 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;

/** A successful Response. Both the assertion and the response are signed. */
export function buildSignedResponse(params: {
  issuer: string;
  /** The service provider's assertion consumer service URL. */
  destination: string;
  /** The service provider's entity ID. */
  audience: string;
  /** ID of the AuthnRequest this answers. */
  inResponseTo: string;
  nameId: string;
  nameIdFormat?: string;
  authnContextClassRef?: string;
  attributes?: Record<string, string[]>;
  keys: SigningKeys;
  now?: Date;
}): string {
  const now = params.now ?? new Date();
  const issueInstant = instant(now);
  const notBefore = instant(new Date(now.getTime() - CLOCK_SKEW_MS));
  const notOnOrAfter = instant(new Date(now.getTime() + ASSERTION_LIFETIME_MS));

  const issuer = escapeXml(params.issuer);
  const destination = escapeXml(params.destination);
  const inResponseTo = escapeXml(params.inResponseTo);

  const attributes = Object.entries(params.attributes ?? {})
    .filter(([, values]) => values.length > 0)
    .map(
      ([name, values]) =>
        `<saml:Attribute Name="${escapeXml(name)}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">` +
        values.map((value) => `<saml:AttributeValue>${escapeXml(value)}</saml:AttributeValue>`).join("") +
        `</saml:Attribute>`
    )
    .join("");

  const xml = [
    `<samlp:Response xmlns:samlp="${NAMESPACES.samlp}" ID="${newId()}" Version="2.0" IssueInstant="${issueInstant}" Destination="${destination}" InResponseTo="${inResponseTo}">`,
    `<saml:Issuer xmlns:saml="${NAMESPACES.saml}">${issuer}</saml:Issuer>`,
    `<samlp:Status><samlp:StatusCode Value="${STATUS_SUCCESS}"/></samlp:Status>`,
    `<saml:Assertion xmlns:saml="${NAMESPACES.saml}" ID="${newId()}" Version="2.0" IssueInstant="${issueInstant}">`,
    `<saml:Issuer>${issuer}</saml:Issuer>`,
    `<saml:Subject>`,
    `<saml:NameID Format="${escapeXml(params.nameIdFormat ?? NAMEID_UNSPECIFIED)}">${escapeXml(params.nameId)}</saml:NameID>`,
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`,
    `<saml:SubjectConfirmationData InResponseTo="${inResponseTo}" NotOnOrAfter="${notOnOrAfter}" Recipient="${destination}"/>`,
    `</saml:SubjectConfirmation>`,
    `</saml:Subject>`,
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">`,
    `<saml:AudienceRestriction><saml:Audience>${escapeXml(params.audience)}</saml:Audience></saml:AudienceRestriction>`,
    `</saml:Conditions>`,
    `<saml:AuthnStatement AuthnInstant="${issueInstant}" SessionIndex="${newId()}">`,
    `<saml:AuthnContext><saml:AuthnContextClassRef>${escapeXml(params.authnContextClassRef ?? AUTHN_CONTEXT_UNSPECIFIED)}</saml:AuthnContextClassRef></saml:AuthnContext>`,
    `</saml:AuthnStatement>`,
    attributes ? `<saml:AttributeStatement>${attributes}</saml:AttributeStatement>` : "",
    `</saml:Assertion>`,
    `</samlp:Response>`,
  ].join("");

  // Inner signature first: the outer one has to cover it.
  return sign(sign(xml, "Assertion", params.keys), "Response", params.keys);
}

/** A signed Response that tells the service provider the sign-in did not succeed. */
export function buildSignedErrorResponse(params: {
  issuer: string;
  destination: string;
  inResponseTo: string;
  /** Second-level status code, for example STATUS_AUTHN_FAILED. */
  statusCode: string;
  message?: string;
  keys: SigningKeys;
  now?: Date;
}): string {
  const xml = [
    `<samlp:Response xmlns:samlp="${NAMESPACES.samlp}" ID="${newId()}" Version="2.0" IssueInstant="${instant(params.now ?? new Date())}" Destination="${escapeXml(params.destination)}" InResponseTo="${escapeXml(params.inResponseTo)}">`,
    `<saml:Issuer xmlns:saml="${NAMESPACES.saml}">${escapeXml(params.issuer)}</saml:Issuer>`,
    `<samlp:Status>`,
    `<samlp:StatusCode Value="${STATUS_RESPONDER}"><samlp:StatusCode Value="${escapeXml(params.statusCode)}"/></samlp:StatusCode>`,
    params.message ? `<samlp:StatusMessage>${escapeXml(params.message)}</samlp:StatusMessage>` : "",
    `</samlp:Status>`,
    `</samlp:Response>`,
  ].join("");

  return sign(xml, "Response", params.keys);
}

// ─── Metadata ──────────────────────────────────────────────────────────────

export function buildIdpMetadata(params: { entityId: string; ssoUrl: string; certificate: string }): string {
  const entityId = escapeXml(params.entityId);
  const ssoUrl = escapeXml(params.ssoUrl);
  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${entityId}">`,
    `<md:IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`,
    `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>`,
    `<ds:X509Certificate>${certificateBody(params.certificate)}</ds:X509Certificate>`,
    `</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`,
    `<md:NameIDFormat>${NAMEID_UNSPECIFIED}</md:NameIDFormat>`,
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${ssoUrl}"/>`,
    `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${ssoUrl}"/>`,
    `</md:IDPSSODescriptor>`,
    `</md:EntityDescriptor>`,
  ].join("");
}
