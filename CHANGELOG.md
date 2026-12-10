# Changelog

## 0.4.0

- **New: `oidc_common.users`**, for an app with a realm of its own to invite
  and remove its users from its backend, with no admin signed in.
  `AppUsers.invite()` finds or creates the person's hub sign-in, creates their
  account in the app's realm already in `<client>-users`, links the two and
  sends the hub's set-up email if needed, undoing its own changes if a step
  fails. `AppUsers.remove()` takes access away and deletes the realm account
  if nothing else uses it. It never touches hub accounts it didn't just make,
  or anyone in `<client>-admins`. Needs the realm set up as a self-service app
  in keycloak-sso. No new dependencies, no migrations, nothing changes for
  apps that don't use it.

## 0.3.0

- **Breaking: users are matched by `sub`, not email** (security review M8).
  A person's Django user is now the one whose username is their Keycloak
  `sub`. Before, it was the one with their email address, so a new holder of
  an old address, or someone who changed their address to another's, signed in
  as that user. Sign-in also needs `email_verified` true, and userinfo whose
  `sub` matches the ID token. Email and names are copied onto the user at each
  sign-in. `OIDC_USERNAME_ALGO` is now ignored. **Upgrading:** set
  `OIDC_LINK_LEGACY_USERS = True` until everyone has signed in once, so each
  old user is linked to its person; see the README's "Upgrading from 0.2 or
  earlier". New management command `oidc_legacy_users`, and new check
  `oidc_common.W003`, a warning while linking is on. No migrations.
- **Back-channel logout survives a Keycloak key rotation** (security review
  M7). Logout tokens are now checked by the new
  `oidc_common.backchannel.LogoutTokenVerifier`. Before, the realm's keys
  were fetched once per process, so after a rotation every logout was refused
  and app sessions stayed alive. Keys are now cached for an hour and fetched
  again on an unknown key id, at most once a minute. Tokens must also have
  `iat`, be no more than 5 minutes old, and not be another kind of token. A
  token with no `kid` now gets a 400, not a 500. `verify_logout_token(token)`
  is unchanged.
- `OIDCSession` rows are deleted once their Django session has ended or
  they're older than the new `OIDC_SESSION_MAX_AGE` (default 10 hours): at
  sign-in, at most hourly, and by the new `purge_oidc_sessions` management
  command. No migrations.
- `BearerTokenVerifier` keeps its keys in the new `oidc_common.jwks.JWKSKeys`,
  shared with logout tokens. Its behaviour and arguments are unchanged.
- **Changes who can sign in.** `KeycloakOIDCBackend` now refuses sign-in
  unless the access token has the client role `OIDC_REQUIRED_ROLE` (default
  `"access"`) on the app's own client. Before upgrading, check that everyone
  who should get in has `<client>/access`, for example through the app's users
  group, and that the client's default scopes include `roles`. Set
  `OIDC_REQUIRED_ROLE = None` to keep the old behaviour; new check
  `oidc_common.W002` then warns. No migrations.
- New system check `oidc_common.W001`: a warning when `OIDC_USE_PKCE` isn't
  `True`. Keycloak is to require PKCE (S256) of every GCU client, and without
  it sign-in fails. No code paths or migrations changed.
- README: apps sign in to their own spoke realm (for example GCU), which sends
  people to the `user-hub` realm to sign in. `REALM_URL` is the spoke, never
  the hub, and `sub` is the person's account in the spoke.

## 0.2.0

- New `oidc_common.bearer`: `BearerTokenVerifier` and the
  `bearer_token_required` view decorator, for apps that expose an API to other
  apps. Checks the signature (JWKS, refetched once on an unknown key id), the
  exact issuer, the audience, `exp`/`iat`, `typ: Bearer` and required scopes.
  It reads no settings, so an app serving several realms can use one verifier
  per realm. Nothing else changed; no migrations.

## 0.1.0

First packaged release. Code is unchanged from the copies previously vendored
as `shared/oidc_common` in code-frontend and `cdk/shared/oidc_common` in
the keycloak code. The migration history is the same, so an existing database
needs no changes.
