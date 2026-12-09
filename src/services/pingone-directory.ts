/**
 * PingOne directory lookup
 *
 * Reads a user's email and mobile number from PingOne with a worker
 * application (client credentials). The SAML provider uses it to enrol the
 * contact PingOne holds before the Authsignal flow starts, so a first-time
 * user never chooses where their codes go.
 */

import { config } from "../config.js";

const lookup = config.directoryLookup;
const TIMEOUT_MS = 5_000;
// Refresh a little before PingOne would reject the token.
const TOKEN_EXPIRY_MARGIN_MS = 60_000;

export interface DirectoryUser {
  email?: string;
  emailVerified: boolean;
  mobilePhone?: string;
}

export class DirectoryLookupError extends Error {
  constructor(operation: string, status: number) {
    super(`PingOne ${operation} failed with status ${status}`);
  }
}

let cachedToken: { value: string; expiresAt: number } | undefined;

async function getAccessToken(): Promise<string> {
  if (cachedToken && cachedToken.expiresAt > Date.now()) return cachedToken.value;

  const basicAuth = Buffer.from(`${lookup.clientId}:${lookup.clientSecret}`).toString("base64");
  const response = await fetch(`${lookup.authBaseUrl}/${lookup.environmentId}/as/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${basicAuth}`,
    },
    body: "grant_type=client_credentials",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) throw new DirectoryLookupError("token request", response.status);

  const token = (await response.json()) as { access_token?: string; expires_in?: number };
  if (!token.access_token) throw new DirectoryLookupError("token request", response.status);

  const lifetimeMs = (token.expires_in ?? 0) * 1000 - TOKEN_EXPIRY_MARGIN_MS;
  cachedToken = lifetimeMs > 0 ? { value: token.access_token, expiresAt: Date.now() + lifetimeMs } : undefined;
  return token.access_token;
}

/** E.164, which is what an SMS authenticator needs. PingOne also stores "+1.4155550100". */
function normalisePhone(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const phone = value.replace(/[\s().-]/g, "");
  return /^\+[1-9]\d{7,14}$/.test(phone) ? phone : undefined;
}

function normaliseEmail(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const email = value.trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254 ? email : undefined;
}

/**
 * Finds the one PingOne user with this username. Returns undefined when there
 * is no such user, or when the match is not exact.
 */
export async function findDirectoryUser(username: string): Promise<DirectoryUser | undefined> {
  const url = new URL(`${lookup.apiBaseUrl}/environments/${lookup.environmentId}/users`);
  url.searchParams.set("filter", `username eq "${username.replace(/["\\]/g, "\\$&")}"`);
  url.searchParams.set("limit", "2");

  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${await getAccessToken()}` },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.status === 401) cachedToken = undefined;
  if (!response.ok) throw new DirectoryLookupError("user lookup", response.status);

  const body = (await response.json()) as { _embedded?: { users?: Array<Record<string, unknown>> } };
  const users = body._embedded?.users ?? [];
  const user = users[0];
  if (users.length !== 1 || !user) return undefined;
  if (typeof user.username !== "string" || user.username.toLowerCase() !== username.toLowerCase()) return undefined;
  if (user.enabled === false) return undefined;

  return {
    email: normaliseEmail(user.email),
    emailVerified: user.emailVerified === true,
    mobilePhone: normalisePhone(user.mobilePhone),
  };
}
