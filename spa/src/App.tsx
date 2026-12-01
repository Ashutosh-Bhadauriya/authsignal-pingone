import { useEffect, useRef, useState } from "react";
import type { User } from "oidc-client-ts";
import { configured, userManager } from "./auth";

type State =
  | { status: "loading" }
  | { status: "signedOut"; error?: string }
  | { status: "signedIn"; user: User };

export function App() {
  const [state, setState] = useState<State>({ status: "loading" });
  // React StrictMode runs effects twice in development; the authorization code
  // can only be redeemed once.
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;

    if (!configured) {
      setState({ status: "signedOut", error: "Set the VITE_PINGONE_* variables in spa/.env" });
      return;
    }

    if (window.location.pathname === "/callback") {
      userManager
        .signinRedirectCallback()
        .then((user) => {
          window.history.replaceState(null, "", "/");
          setState({ status: "signedIn", user });
        })
        .catch((error: Error) => {
          window.history.replaceState(null, "", "/");
          setState({ status: "signedOut", error: error.message });
        });
      return;
    }

    userManager
      .getUser()
      .then((user) =>
        setState(user && !user.expired ? { status: "signedIn", user } : { status: "signedOut" }),
      )
      .catch(() => setState({ status: "signedOut" }));
  }, []);

  return (
    <main className="page">
      <div className="brand">
        <span className="pill pill-ping">PingOne</span>
        <span className="plus">+</span>
        <span className="pill pill-authsignal">Authsignal</span>
      </div>

      {state.status === "loading" && <p className="muted center">Loading...</p>}
      {state.status === "signedOut" && <SignedOut error={state.error} />}
      {state.status === "signedIn" && <SignedIn user={state.user} />}
    </main>
  );
}

function SignedOut({ error }: { error?: string }) {
  return (
    <section className="card center">
      <h1>Demo App</h1>
      <p className="muted">
        Sign in with PingOne. PingOne checks your password, then hands you to Authsignal for the
        second factor.
      </p>
      {error && <p className="error">{error}</p>}
      <button className="primary" disabled={!configured} onClick={() => userManager.signinRedirect()}>
        Sign in
      </button>
    </section>
  );
}

function SignedIn({ user }: { user: User }) {
  const claims = user.profile;
  const amr = Array.isArray(claims.amr) ? claims.amr.join(", ") : undefined;
  const signedInAt = claims.auth_time ? new Date(claims.auth_time * 1000).toLocaleString() : undefined;

  const name = [claims.given_name, claims.family_name].filter(Boolean).join(" ") || claims.name;

  // PingOne only sends acr, amr and auth_time in some configurations, so rows
  // without a value are left out.
  const rows = (
    [
      ["Signed in as", claims.email ?? claims.preferred_username],
      ["Name", name],
      ["PingOne user ID", claims.sub],
      ["Sign-on policy", typeof claims.acr === "string" ? claims.acr : undefined],
      ["Methods (amr)", amr],
      ["Signed in at", signedInAt],
    ] as [string, string | undefined][]
  ).filter(([, value]) => Boolean(value));

  return (
    <section className="card">
      <div className="card-head">
        <div>
          <h1>Signed in</h1>
          <p className="muted small">PingOne password, then Authsignal MFA.</p>
        </div>
        <button className="secondary" onClick={() => userManager.signoutRedirect()}>
          Sign out
        </button>
      </div>
      <dl className="rows">
        {rows.map(([label, value]) => (
          <div className="row" key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <details>
        <summary>ID token claims from PingOne</summary>
        <pre>{JSON.stringify(claims, null, 2)}</pre>
      </details>
    </section>
  );
}
