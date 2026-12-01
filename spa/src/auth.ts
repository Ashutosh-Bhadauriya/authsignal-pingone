import { UserManager, WebStorageStateStore } from "oidc-client-ts";

const environmentId = import.meta.env.VITE_PINGONE_ENVIRONMENT_ID as string | undefined;
const clientId = import.meta.env.VITE_PINGONE_CLIENT_ID as string | undefined;
const authBaseUrl =
  (import.meta.env.VITE_PINGONE_AUTH_BASE_URL as string | undefined) ?? "https://auth.pingone.com";

export const configured = Boolean(environmentId && clientId);

// PingOne is the only identity provider this app knows about. The Authsignal
// step is part of PingOne's sign-on policy, so there is no Authsignal code here.
export const userManager = new UserManager({
  authority: `${authBaseUrl}/${environmentId}/as`,
  client_id: clientId ?? "",
  redirect_uri: `${window.location.origin}/callback`,
  post_logout_redirect_uri: `${window.location.origin}/`,
  response_type: "code", // authorization code with PKCE, no client secret
  scope: "openid profile email",
  // Optional: name the sign-on policy to run, for an application that has
  // more than one assigned.
  acr_values: (import.meta.env.VITE_PINGONE_ACR_VALUES as string | undefined) || undefined,
  // Tokens live for this tab only and are gone when it closes.
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
});
