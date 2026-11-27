# Changelog

## Unreleased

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
