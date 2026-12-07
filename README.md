# django-oidc-common

A reusable Django app that provides the Keycloak OIDC plumbing shared by our
Django apps login 'session tracking', 'logout', and 'OIDC back-channel logout'.

With it, a new app chooses how it is reached with one setting, instead of
copying the login and logout code.

New to Keycloak? Start with [Signing users in](docs/Signing%20users%20in.md), a
step-by-step guide to adding sign-in, sign-out and API token checks to a
Django app.

If your app's users sign in only with a code emailed to them, with no
password, see [Using only email verification](docs/Using%20only%20email%20verification.md).

# PUBLIC
```
This repository incorportates common code will be incorporated into the applications using the GCU authentication flow and therefore MUST be public.
```

## Install

Add it to the app's `requirements.txt`, pinned to a release tag:

```
django-oidc-common @ git+https://github.com/uk-gov-cyber/django-oidc-common.git@v0.4.0
```

This pulls in `Django`, `mozilla-django-oidc`, `PyJWT[crypto]` and `requests`
as dependencies. Pin exact versions of those in the app's own
`requirements.txt` as usual.

`pip` needs `git` on the path to install from a git URL.

### Private repository: installing in Docker

If this repository is private, `pip` needs a GitHub token to clone it. Pass the
token as a BuildKit secret so that it is never written into an image layer:

```dockerfile
RUN --mount=type=secret,id=github_token \
    apt-get update && apt-get install -y --no-install-recommends git \
    && if [ -s /run/secrets/github_token ]; then \
         export GIT_CONFIG_COUNT=1 \
                GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/github_token)@github.com/.insteadOf" \
                GIT_CONFIG_VALUE_0="https://github.com/"; \
       fi \
    && pip install --no-cache-dir -r requirements.txt \
    && apt-get purge -y --auto-remove git && rm -rf /var/lib/apt/lists/*
```

Build it locally with:

```sh
GITHUB_TOKEN=$(gh auth token) docker build --secret id=github_token,env=GITHUB_TOKEN .
```

With CDK, pass `build_secrets={"github_token": "env=GITHUB_TOKEN"}` to
`DockerImageAsset`. Use a fine-grained token that has read-only **Contents**
access to this repository and nothing else. If the repository is public, leave
the secret out: the `if` skips it and the install works without a token.

## What it provides

- `oidc_common.auth.KeycloakOIDCBackend`: a `mozilla_django_oidc` backend
  that captures the Keycloak session id (`sid`) and subject (`sub`) from the
  ID token at login.
- `oidc_common.models.OIDCSession`: maps that `sid`/`sub` to the local Django
  session it produced, so that a later back-channel logout notification can
  find and end it.
- `oidc_common.middleware.HealthCheckMiddleware`: answers `/healthz/` before
  Django's `ALLOWED_HOSTS` check runs, because an ALB probes a task by its
  private IP rather than by domain name.
- `oidc_common.bearer`: `BearerTokenVerifier` and `bearer_token_required`,
  for views called by other apps with a Keycloak access token. See
  [APIs called with a bearer token](#apis-called-with-a-bearer-token).
- `oidc_common.users`: `AppUsers`, for an app with a realm of its own to
  invite and remove its users from its backend. See
  [Inviting and removing users](#inviting-and-removing-users).
- `oidc_common.views` and `oidc_common.urls`: the `logout`, `logged_out` and
  `backchannel_logout` views, mounted at `/logout/`, `/logged-out/` and
  `/oidc/backchannel-logout/`.

An app that uses this package still owns its own `home` view and templates.
The package provides only the OIDC plumbing, not app content.

## Wiring it into an app

```python
# settings.py
INSTALLED_APPS = [
    ...,
    "mozilla_django_oidc",
    "oidc_common",
]
AUTHENTICATION_BACKENDS = (
    "oidc_common.auth.KeycloakOIDCBackend",
    "django.contrib.auth.backends.ModelBackend",
)
MIDDLEWARE = [
    "oidc_common.middleware.HealthCheckMiddleware",  # must be first
    ...,
]
SSO_MODE = "both"  # or "sso_only", which also needs PORTAL_URL
```

```python
# urls.py
urlpatterns = [
    path("oidc/", include("mozilla_django_oidc.urls")),
    path("", include("oidc_common.urls")),
    path("", views.home, name="home"),  # the app's own content
]
```

The `/logged-out/` page extends `base.html` and fills its `title` and
`content` blocks, so the app must provide a `base.html` template.

## `SSO_MODE`: the one decision an app makes

- `SSO_MODE = "sso_only"`: the app is only reached through a portal, and the
  portal decides what a logged-out user sees. `logout()` sends the browser to
  `PORTAL_URL`, which is required in this mode.
- `SSO_MODE = "both"` (the default): the app can also be reached directly,
  with no portal guaranteed to exist. `logout()` sends the browser to this
  package's `/logged-out/` page. That page tries `window.close()`. If the
  browser blocks it, because a script didn't open the tab, the page goes
  back to `document.referrer`. Register `<app>/logged-out/` as a valid post
  logout redirect URI on the Keycloak client.

The back-channel logout receiver (`/oidc/backchannel-logout/`) is always
mounted, whatever the mode. If no other app shares a session with this one,
there is never an `OIDCSession` row for a notification to match, so it does
nothing.

### Checking logout tokens

`oidc_common.backchannel.LogoutTokenVerifier` checks each logout token:

- the signature, against the realm's signing keys. They're cached for an
  hour, and fetched again when a token names a key id we don't have, so a
  Keycloak key rotation needs no restart. That refetch happens at most once a
  minute, so made-up key ids can't make the app call Keycloak on every
  request;
- `iss` is exactly `REALM_URL`, `aud` includes `OIDC_RP_CLIENT_ID`, and `iat`
  is present and no more than 5 minutes old (plus a minute's leeway). `exp` is
  checked if present; Keycloak may not send one;
- it is a logout token: the back-channel logout event, no `nonce`, a `sub`
  and/or `sid`, and no `typ` of another kind of token (`ID`, `Bearer`, ...).

Anything else gets a 400. It reads no settings, so an app serving several
realms can keep one per realm.

### Tidying up `OIDCSession` rows

Each sign-in adds a row. Rows whose Django session has ended, or older than
`OIDC_SESSION_MAX_AGE` seconds (default 36000, Keycloak's default SSO
session max lifespan of 10 hours), are deleted at sign-in, at most once an
hour per process. `python manage.py purge_oidc_sessions` does the same, for a
scheduled job. Only rows older than 5 minutes are checked against the
sessions table, because a sign-in's session is saved only as its response
goes out. With sessions that aren't in the database, only the age is used.

## Settings the app must provide

The package reads these from `django.conf.settings`. Their values are
specific to each app:

| Setting | Notes |
| --- | --- |
| `OIDC_RP_CLIENT_ID`, `OIDC_RP_CLIENT_SECRET` | From the app's Keycloak client |
| `OIDC_RP_SIGN_ALGO` | Normally `"RS256"` |
| `REALM_URL` | For example `f"{KEYCLOAK_BASE_URL}/realms/MYREALM"`. This is the expected `iss` of logout tokens. |
| `OIDC_OP_JWKS_ENDPOINT` | `f"{REALM_URL}/protocol/openid-connect/certs"` |
| `OIDC_OP_LOGOUT_ENDPOINT` | `f"{REALM_URL}/protocol/openid-connect/logout"` |
| `OIDC_VERIFY_SSL` | `True`, except in local development against a self-signed Keycloak |
| `OIDC_STORE_ID_TOKEN = True` | Required, so that `logout()` can send `id_token_hint` |
| `OIDC_USE_PKCE = True` | Required once Keycloak requires PKCE of the app's client (security review H3); harmless before. Check `oidc_common.W001` warns while it's off |
| `SSO_MODE`, `PORTAL_URL` | See above |
| `OIDC_REQUIRED_ROLE` | Optional. The app's own client role a person needs to sign in; defaults to `"access"`. See below |
| `OIDC_LINK_LEGACY_USERS` | Optional, `False`. Only while upgrading from 0.2: see [Upgrading from 0.2 or earlier](#upgrading-from-02-or-earlier) |
| `OIDC_SESSION_MAX_AGE` | Optional. Seconds before an `OIDCSession` row is deleted; defaults to `36000`. Set it to the realm's SSO Session Max |

### Who can sign in

Keycloak lets anyone who can sign in to the realm through to every app in it,
and with a hub that's everyone in `user-hub`. So `KeycloakOIDCBackend`
refuses sign-in unless the person's access token has the role
`OIDC_REQUIRED_ROLE` (default `"access"`) on the app's own client
(`OIDC_RP_CLIENT_ID`). The portal's users groups grant `<client>/access`.

- The client's default scopes must include `roles`, so the token carries
  `resource_access`. A client's own roles are in its tokens even with full
  scope off.
- Refused sign-ins fail like any other mozilla-django-oidc failure: the
  browser goes to `LOGIN_REDIRECT_URL_FAILURE` and the reason is logged as a
  warning.
- It's checked at sign-in only. Someone whose role is removed keeps their
  Django session until it ends or a back-channel logout ends it.
- An app that really is open to everyone in the realm sets
  `OIDC_REQUIRED_ROLE = None`; check `oidc_common.W002` then warns.

### Who a user is

A person's Django user is the one whose username is their Keycloak account's
`sub`, which never changes and is never reused. Their email address doesn't
decide it, because an address can change or later belong to someone else
(security review M8). So:

- a new person gets a new user named by their `sub`;
- the same `sub` is always the same user, whatever their email is now;
- someone given an old address gets their own new user, not the old one;
- local users made with `createsuperuser` and the like are never matched.

Sign-in also needs a verified email (`email_verified` true) and userinfo about
the same person as the ID token. Email, first name and last name are copied
onto the user at each sign-in, for display. `OIDC_USERNAME_ALGO` is ignored.

#### Upgrading from 0.2 or earlier

Users made by 0.2 were named with a hash of their email. Without help, each
person would get a new, empty user at their next sign-in. To keep their old
ones:

1. Set `OIDC_LINK_LEGACY_USERS = True` and deploy. At each person's first
   sign-in, the old user made for their verified email gets their `sub`.
   Check `oidc_common.W003` warns while it's on.
2. `python manage.py oidc_legacy_users` lists old users not yet linked.
3. Once everyone who still needs access has signed in, run
   `python manage.py oidc_legacy_users --deactivate`, remove the setting, and
   deploy. Leaving it on would let a new holder of an old address take over
   the old user.

### Hub and spoke

Each app signs in to its own spoke realm, such as `GCU`. The spoke sends the
browser on to the `user-hub` realm, where people have their one account and
password, and back again. The app never talks to the hub:

- `REALM_URL` and every `OIDC_OP_*` endpoint use the spoke realm, never
  `user-hub`. Tokens and logout tokens are issued by the spoke.
- `sub` is the person's account in the spoke. It's created the first time they
  sign in through the hub, so it's new for everyone after the move to the hub,
  and an app can't add someone to a group before their first sign-in. The
  portal can invite them instead: it makes their hub account and a linked
  spoke account straight away.
- Signing out of the hub ends every spoke session, and each spoke sends its
  apps a back-channel logout, which `/oidc/backchannel-logout/` handles.

`mozilla_django_oidc` also needs `OIDC_OP_AUTHORIZATION_ENDPOINT`,
`OIDC_OP_TOKEN_ENDPOINT` and `OIDC_OP_USER_ENDPOINT`.

The package does not decide where an app gets `OIDC_RP_CLIENT_ID` and
`OIDC_RP_CLIENT_SECRET` from, such as AWS Secrets Manager or environment
variables. That choice is specific to each app.

## Migrations

The `OIDCSession` migration ships inside this package, so every app that uses
it shares one migration history. The app's normal `python manage.py migrate`
applies it.

If you change `models.py`, generate the migration here, not in a consuming
app:

```sh
DJANGO_SETTINGS_MODULE=tests.settings python -m django makemigrations oidc_common
```

CI fails if `models.py` and the migrations get out of step.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]" ruff
pytest
ruff check . && ruff format --check .
```

## Releasing

1. Update `version` in `pyproject.toml` and add an entry to `CHANGELOG.md`.
2. Merge to `main`, then tag the release: `git tag v0.4.0 && git push origin v0.4.0`.
   CI checks that the tag matches the version in `pyproject.toml`.
3. In each consuming app, change the `@vX.Y.Z` in `requirements.txt`.

Follow semantic versioning. A change to a model, a URL, or a required setting
is a breaking change for consuming apps.

## APIs called with a bearer token

For a view that another app calls with an access token (usually from the
client credentials grant), rather than a signed-in browser:

```python
from oidc_common.bearer import BearerTokenVerifier, bearer_token_required

verifier = BearerTokenVerifier(
    issuer="https://<keycloak host>/realms/<realm>",
    audience="<this app's client id>",
)


@bearer_token_required(verifier, scopes=["things:create"])
def create_thing(request):
    calling_client = request.bearer_claims["azp"]
    ...
```

It refuses (401) a token that isn't signed by the realm, has another issuer,
doesn't name this app in `aud`, has expired, or isn't an access token
(`typ` must be `Bearer`; ID, refresh and logout tokens are refused). A valid
token without every listed scope gets 403. Responses carry an RFC 6750
`WWW-Authenticate` header. The view is CSRF-exempt, because it's
authenticated by the header and never by cookies.

`bearer_token_required` also takes a callable instead of a verifier: it's
given the token's (unverified) issuer and returns the verifier for it, or
`None` to refuse. An app serving several realms uses that to keep one verifier
per realm; the chosen verifier still checks the issuer exactly.

Keycloak setup for the calling app:

1. **Client scopes → Create client scope:** name it after the scope, e.g.
   `things:create`, type **None**, **Include in token scope** on.
2. On that scope, **Mappers → By configuration → Audience:** Included client
   audience = this app's client, **Add to access token** on. Without it, `aud`
   doesn't name this app and every token is refused.
3. **Clients → the calling client → Client scopes → Add client scope** →
   `things:create` as **Default** (or Optional, and request it with
   `scope=things:create`).

Give the scope only to the clients that should call the API.

## Inviting and removing users

`oidc_common.users` lets an app that has a **realm of its own** (such as
`sso-test`) invite and remove its users from its backend, with no admin
signed in. The step-by-step guide, with examples, is
[Adding standalone app accounts to Keycloak](docs/Adding%20standalone%20app%20accounts%20to%20Keycloak.md). It talks to Keycloak's Admin API directly, as two service accounts
whose rights stop at the app's own groups:

| Account | Realm | May |
| --- | --- | --- |
| The app's client (`OIDC_RP_CLIENT_ID`) | The app's realm | Create, link, add, remove and delete members of `<client>-users`. Nothing about `<client>-admins` |
| A hub client (`OIDC_HUB_CLIENT_ID`) | `user-hub` | Find people by email; create and email hub accounts in `OIDC_HUB_MANAGED_GROUP` only |

The realm must be set up as a self-service app in keycloak-sso first: see
`docs/Keycloak-Management/App self-service users.md` there, and prove it with
`scripts/self_service_check.py`. Without that set-up, Keycloak refuses every
change with 403.

```python
# settings.py, besides the sign-in settings above
KEYCLOAK_ADMIN_URL = "https://gcuadmins.gcu.service.security.gov.uk"
OIDC_HUB_CLIENT_ID = "my-app-hub"
OIDC_HUB_CLIENT_SECRET = os.environ["OIDC_HUB_CLIENT_SECRET"]
OIDC_HUB_MANAGED_GROUP = "my-app-client-managed"
```

```python
from oidc_common.users import AppUsers, KeycloakError, UserAdminError

users = AppUsers.from_settings()  # build once; it caches its tokens

try:
    result = users.invite("jo@example.gov.uk", "Jo", "Bloggs")
except UserAdminError as e:  # refused here; str(e) is safe to show
    ...
except KeycloakError as e:  # Keycloak refused or failed; e.status, e.detail
    ...

users.remove(result.user_id)
users.members()  # the people with access
```

`invite()` returns an `InviteResult` with the person's `user_id` in the app's
realm and an `outcome`:

| Outcome | Meaning |
| --- | --- |
| `INVITED` | New sign-in made; `user-hub` emailed them to verify their address and set a password |
| `REINVITED` | They had a sign-in that was never set up; emailed again |
| `GRANTED` | They already had a sign-in; access given, no email |
| `ALREADY` | They already had access; nothing changed |

It refuses to link to a hub account with a password but an unverified
address, because that may not be the inbox owner's (security review M5). If a
step fails, it deletes what it created in that call and raises the original
error.

`remove(user_id)` returns `DELETED` (the account was used only for this app,
so it's deleted), `REMOVED` (access taken away; the account is kept for its
other groups) or `NOT_MEMBER`. It refuses admins: an admin removes another
admin on the portal or in the console. It never deletes or changes the
person's hub sign-in, which other realms may use; unused hub accounts are
tidied up centrally.

**What the app must still do:**

- Check that whoever asks may invite or remove, and log who asked and what
  was done.
- Decide which email domains may be invited.
- Keep both client secrets in a secret store.
- Call from addresses the admin hostname's firewall allows: the app's NAT
  gateways, registered with the platform team.

Without Django settings, build it from the parts: `AdminApi` for each realm,
`DirectHub` for the hub side, and `AppUsers(realm_api, client_id, hub)`.
