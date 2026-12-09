/**
 * First-time enrolment from the directory
 *
 * A user with no Authsignal authenticators is enrolled with the email and/or
 * mobile number PingOne holds for them, as already verified, before the flow
 * starts. The flow then only needs a verification step: the code goes to the
 * directory contact, and the user is never asked where to send it.
 *
 * Only call this for a user PingOne has vouched for (a signed SAML request).
 */

import { config } from "../config.js";
import { enrolVerifiedContact, listAuthenticators } from "./authsignal.js";
import { findDirectoryUser } from "./pingone-directory.js";

const lookup = config.directoryLookup;

export type DirectoryEnrolmentResult =
  | { outcome: "already_enrolled" }
  | { outcome: "enrolled"; methods: string[] }
  | { outcome: "not_enrolled"; reason: string };

export async function enrolFromDirectory(userId: string): Promise<DirectoryEnrolmentResult> {
  // Returning users skip the directory call altogether.
  if ((await listAuthenticators(userId)).length > 0) return { outcome: "already_enrolled" };

  const user = await findDirectoryUser(userId);
  if (!user) return { outcome: "not_enrolled", reason: "PingOne has no matching user" };

  const enrolled: string[] = [];
  const skipped: string[] = [];

  if (lookup.methods.includes("EMAIL_OTP")) {
    if (!user.email) skipped.push("no usable email");
    else if (lookup.requireVerifiedEmail && !user.emailVerified) skipped.push("email is not verified in PingOne");
    else {
      await enrolVerifiedContact(userId, { verificationMethod: "EMAIL_OTP", email: user.email });
      enrolled.push("EMAIL_OTP");
    }
  }

  if (lookup.methods.includes("SMS")) {
    if (!user.mobilePhone) skipped.push("no usable mobile number");
    else {
      await enrolVerifiedContact(userId, { verificationMethod: "SMS", phoneNumber: user.mobilePhone });
      enrolled.push("SMS");
    }
  }

  return enrolled.length > 0
    ? { outcome: "enrolled", methods: enrolled }
    : { outcome: "not_enrolled", reason: skipped.join(", ") };
}
