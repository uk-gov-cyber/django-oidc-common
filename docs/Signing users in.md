# Signing users in with django-oidc-common

This guide is for Python and Django developers who need their application to sign people in through  Keycloak, but have never used Keycloak. It explains the few Keycloak principals you need, then walks through wiring this package, `django-oidc-common`, into a Django app. By the end, your app will:

- send people to Keycloak to sign in, and let in only those given access to your app;
- sign people out properly, including when they sign out somewhere else;
- optionally, accept calls from other services that present a Keycloak access token.

The app developer does not write any sign-in code, the package and its dependency `mozilla-django-oidc` are available and all the developer needs to do is add settings, URLs and a few lines of view code.

If your app's users will sign in only with a code emailed to them, with no password, follow [Using only email verification.md](Using%20only%20email%20verification.md) instead.

**Contents**

1. [Keycloak in five ideas](#keycloak-in-five-ideas)
2. [Before you start: get a Keycloak client](#before-you-start-get-a-keycloak-client)
3. [Install and configure the package](#install-and-configure-the-package)
4. [Sign people in and out of your web pages](#sign-people-in-and-out-of-your-web-pages)
5. [Protect API endpoints with access tokens](#protect-api-endpoints-with-access-tokens)
6. [Run it locally and check it works](#run-it-locally-and-check-it-works)
7. [When something goes wrong](#when-something-goes-wrong)
8. [Reference](#reference)

## Keycloak in five ideas

| Term | What it means for you |
| --- | --- |
| **Keycloak** | The service that holds people's accounts and passwords and checks them. Your app never sees a password. |
| **Realm** | A separate set of accounts, applications and settings inside Keycloak, such as `MY-APP`. Your app belongs to one realm. |
| **Client** | Your application's registration in a realm. It has a **Client ID** (its name, such as `my-app-client`) and a **client secret** (a password for the app). |
| **Token** | A signed message from Keycloak identiofying the person and what they may do. Your app checks the signature, so it can't be forged. |
| **OpenID Connect (OIDC)** | The standard way apps and Keycloak communicate handled by the package. |

### What happens when someone signs in

1. A user opens the app. It confirms they aren't signed in and sends their browser to Keycloak.
2. Keycloak shows its sign-in page. With our **hub and spoke** set-up, your realm (`my-app`) passes them on to the `user-hub` realm, where everyone has their one account and password, and back again. Your app never deals with the hub.
3. Keycloak sends the browser back to your app's `/oidc/callback/` address with a one-time code.
4. Your app swaps that code for tokens, server to server, using its client secret.
5. The package checks the tokens, checks the person has the `access` role on your client, and signs them in to a normal Django session. `request.user` is now set.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Your app
    participant S as Your realm (spoke)
    participant H as user-hub
    B->>A: 1. Opens a protected page
    A->>B: 2. Redirect to Keycloak
    B->>S: 3. Sign in at your realm
    S->>H: 4. Sends them on to user-hub
    H->>S: 5. Signed in at the hub
    S->>B: 6. Back with a one-time code
    B->>A: 7. Code to /oidc/callback/
    A->>S: 8. Code + secret for tokens (server to server)
    Note over A: 9. Checks the access role and signs them in
```

Only step 8 needs your client secret, and it happens between your server and Keycloak, never in the browser.

## Prerequisite : Domain registration

1. Any new root domain must first be registered with keycloak; this can be a full domain name if that is the only use of that dommain in keycloak. 
This must be registered in keycloak by a keycloak admin.
2. For security purposes the app public address must be registered with the SSO infrastructre.
The address is added to the cloudfront/waf allow lists by the infrastructure team.


## Prerequisite : get a Keycloak client

Your app needs its own client in Keycloak before any code will work. You don't set this up in Keycloak yourself; you request it on the portal or via a keycloak administrator.

1. Sign in to the portal, `https://sso.gcu.service.security.gov.uk`, and choose **Create new client**.
2. Fill in the form:
    - **Client ID:** 3 to 41 letters, digits and dashes, starting with a letter, such as `my-app-client`. It can't end in `-users` or `-admins`. Choose carefully: it can't be changed later.
    - **Host:** your app's address, such as `my-app.security.gov.uk`. It must be on an allowed domain and already resolve in DNS.
    - **Paths:** keep the defaults the package uses: callback `/oidc/callback/`, signed-out page `/logged-out/`, back-channel logout `/oidc/backchannel-logout/`.
    - **First admin:** usually you. They manage who can use the app.
3. Send the request. A realm admin reviews it and approves or rejects it. You can follow it under **Client requests**.
4. Once approved, the first admin signs in, opens **Client requests → Reveal the secret**, and copies the secret straight into your app's secret store. **It's shown once only.** If it's lost, a realm admin has to reset it.

You then have everything the code needs:

| You need | Example | Where it comes from |
| --- | --- | --- |
| Keycloak address | `https://gcu.service.security.gov.uk` | Fixed per environment |
| Realm | `MY-APP` | Shown on the approved request |
| Client ID | `my-app-client` | What you asked for |
| Client secret | a long random string | **Reveal the secret**, once |
| Issuer (`REALM_URL`) | `https://gcu.service.security.gov.uk/realms/MY-APP` | Keycloak address + `/realms/` + realm |

Approval also creates a role, `access`, on your client, and two groups: `my-app-client-users` (people who may use the app) and `my-app-client-admins` (people who manage it). Your first admin adds and invites users on the portal, from your app's card → **Admin → Users and admins**. Until someone is in the users group, they can't sign in to your app, however valid their account is.

Keep the client secret out of code and out of git. Put it in AWS Secrets Manager, or another secret store, and read it into an environment variable at start-up.

## Install and configure the package

Four files change: `requirements.txt`, `settings.py`, `urls.py` and a `base.html` template. A complete working example is `gcu-sso-frontend/TestApps/BothWaysApp`; copy from it when in doubt.

### 1. Add the package

Add it to `requirements.txt`, pinned to a release tag:

```
django-oidc-common @ git+https://github.com/uk-gov-cyber/django-oidc-common.git@v0.4.0
```

This also installs `Django`, `mozilla-django-oidc`, `PyJWT[crypto]` and `requests`. Pin exact versions of those too, as the example app does. `pip` needs `git` available to install from a git URL; in a Docker image, install `git` before `pip install` and remove it afterwards. The [README](../README.md#private-repository-installing-in-docker) shows how.

### 2. Settings

Add this to `settings.py`. Only the first block changes from app to app.

```python
import os

# --- Your app's values -------------------------------------------------
KEYCLOAK_BASE_URL = os.environ.get("KEYCLOAK_BASE_URL", "https://gcu.service.security.gov.uk")
KEYCLOAK_REALM = os.environ.get("KEYCLOAK_REALM", "MY-APP")
OIDC_RP_CLIENT_ID = os.environ["OIDC_RP_CLIENT_ID"]          # e.g. "my-app-client"
OIDC_RP_CLIENT_SECRET = os.environ["OIDC_RP_CLIENT_SECRET"]  # from your secret store

# --- Keycloak's addresses: derived, don't change ---------------------
REALM_URL = f"{KEYCLOAK_BASE_URL}/realms/{KEYCLOAK_REALM}"
OIDC_OP_AUTHORIZATION_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/auth"
OIDC_OP_TOKEN_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/token"
OIDC_OP_USER_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/userinfo"
OIDC_OP_JWKS_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/certs"
OIDC_OP_LOGOUT_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/logout"

# --- How sign-in behaves -----------------------------------------------
OIDC_RP_SIGN_ALGO = "RS256"
OIDC_RP_SCOPES = "openid email profile"
OIDC_USE_PKCE = True          # Keycloak requires it
OIDC_STORE_ID_TOKEN = True    # needed to sign out of Keycloak
OIDC_VERIFY_SSL = True
SSO_MODE = "both"             # see below

LOGIN_URL = "oidc_authentication_init"
LOGIN_REDIRECT_URL = "home"   # where people land after signing in
LOGIN_REDIRECT_URL_FAILURE = "/no-access/"  # a path, not a URL name; a page that doesn't need sign-in

# --- Django wiring -----------------------------------------------------
INSTALLED_APPS = [
    # ... Django's own apps ...
    "mozilla_django_oidc",
    "oidc_common",
]
AUTHENTICATION_BACKENDS = (
    "oidc_common.auth.KeycloakOIDCBackend",
    "django.contrib.auth.backends.ModelBackend",
)
MIDDLEWARE = [
    "oidc_common.middleware.HealthCheckMiddleware",  # must be first
    # ... Django's usual middleware, including sessions and auth ...
]

# Behind a load balancer that ends HTTPS:
USE_X_FORWARDED_HOST = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SAMESITE = "Lax"   # the sign-in callback needs the cookie
```

**Choosing `SSO_MODE`.** It only decides where people land after signing out:

- `"both"` (the default): your app can be opened directly, not only from the portal. Signing out lands on the package's own `/logged-out/` page.
- `"sso_only"`: people only reach your app through the portal. Signing out sends them to `PORTAL_URL`, which you must then set, for example `https://sso.gcu.service.security.gov.uk/logged-out/`.

**Development and production.** The non-production Keycloak is `https://gcu.nonprod.security.gov.uk`. Set `KEYCLOAK_BASE_URL` per environment rather than editing code.

### 3. URLs

```python
# urls.py
from django.urls import include, path
from . import views

urlpatterns = [
    path("oidc/", include("mozilla_django_oidc.urls")),  # sign-in and callback
    path("", include("oidc_common.urls")),                # sign-out and logout notices
    path("", views.home, name="home"),                    # your own pages
    path("no-access/", views.no_access, name="no_access"),
]
```

That gives your app these addresses. The first three must match what's registered on your Keycloak client, character for character, including the final `/`:

| Address | What it's for |
| --- | --- |
| `/oidc/callback/` | Keycloak sends the browser back here after sign-in |
| `/logged-out/` | Where people land after signing out (`SSO_MODE = "both"`) |
| `/oidc/backchannel-logout/` | Keycloak tells your app, server to server, that someone signed out elsewhere |
| `/oidc/authenticate/` | Starts sign-in. Send people here, or let `@login_required` do it |
| `/logout/` | Signs out of your app and of Keycloak |
| `/healthz/` | Load balancer health check; answers before `ALLOWED_HOSTS` is checked |

### 4. A `base.html` template and the database

The package's `/logged-out/` page extends `base.html` and fills its `title` and `content` blocks, so your app must have a `base.html` with those two blocks.

The package has one table, which records each sign-in so a sign-out elsewhere can end it. Create it with your normal `python manage.py migrate`. Run `python manage.py purge_oidc_sessions` on a schedule if you want old rows tidied up outside sign-in.

Then run `python manage.py check`. The package adds warnings for risky settings: `oidc_common.W001` if PKCE is off, and `W002` if anyone in the realm could sign in.

## Sign people in and out of your web pages

Once the settings are in, signing in is standard Django: protect a view, and anyone not signed in is sent to Keycloak and back.

### Protect your pages

```python
# views.py
from django.contrib.auth.decorators import login_required
from django.shortcuts import render

@login_required
def home(request):
    return render(request, "home.html", {"user": request.user})

def no_access(request):  # not login_required
    return render(request, "no_access.html", status=403)
```

For class-based views, use `LoginRequiredMixin`. To send someone to sign in from a link, point it at `{% url 'oidc_authentication_init' %}` (`/oidc/authenticate/`).

### Who is signed in

`request.user` is an ordinary Django user, created the first time each person signs in:

| Field | Holds | Use it for |
| --- | --- | --- |
| `username` | The person's Keycloak ID (`sub`), such as `3f1c…-9a2e` | Linking your own data to a person. It never changes and is never reused |
| `email` | Their verified email address | Display and contact only. It can change, so never use it as a key |
| `first_name`, `last_name` | Their name | Display only |

Email and names are refreshed at every sign-in. Users you create yourself with `createsuperuser` are never matched to a Keycloak sign-in.

### Who is allowed in

Anyone with an account could sign in to Keycloak, so the package lets in only people who have your client's `access` role. They get it by being in `<your client>-users`, which your app's admins manage on the portal. Everyone else is refused at sign-in.

- A refused sign-in goes to `LOGIN_REDIRECT_URL_FAILURE` (default `/`), and the reason is logged as a warning from `oidc_common.auth`. **Set it to a page that doesn't need sign-in**, such as the `no_access` page above. If it points at a protected page, the browser bounces between your app and Keycloak.
- The role is checked at sign-in only. If someone is removed from the users group, they keep their current session until it ends or they sign out.
- To use a different role, set `OIDC_REQUIRED_ROLE`. Only set it to `None` if your app really is for everyone in the realm.
- Sign-in also needs a verified email address. Keycloak's `user-hub` makes people verify it before they can sign in.

Finer-grained permissions inside your app, such as editors versus readers, are up to you. Keep them in your own tables, keyed on `request.user`.

### Sign out

Signing out must be a **POST** with Django's CSRF token, so another site can't sign your users out with a link:

```html
<form action="{% url 'logout' %}" method="post">
  {% csrf_token %}
  <button type="submit">Sign out</button>
</form>
```

This ends the Django session, then sends the browser to Keycloak to end the single sign-on session too, so the person is signed out of every app. A plain link to `/logout/` shows a page with a **Sign out** button rather than signing out straight away.

### Signing out elsewhere

If someone signs out of the portal or another app, Keycloak calls your `/oidc/backchannel-logout/` address directly, server to server. The package checks the message's signature and deletes that person's session in your app. You don't write anything for this, but two things must be true:

- Keycloak must be able to reach your app over HTTPS at that address.
- Your sessions must be in the database or cache (Django's default database sessions work). The package deletes the session by its key, so cookie-based sessions can't be ended this way.

## Protect API endpoints with access tokens

An API called by another service has no browser and no sign-in page. Instead, the calling service gets an **access token** from Keycloak and sends it with every request, in the header `Authorization: Bearer <token>`. Your API checks the token with `oidc_common.bearer`.

### Your API: check the token

```python
# views.py
from django.conf import settings
from django.http import JsonResponse
from oidc_common.bearer import BearerTokenVerifier, bearer_token_required

# Build it once, at import time: it caches Keycloak's signing keys.
verifier = BearerTokenVerifier(
    issuer=settings.REALM_URL,            # https://gcu.service.security.gov.uk/realms/MY-APP
    audience=settings.OIDC_RP_CLIENT_ID,  # your API's own Client ID
)

@bearer_token_required(verifier, scopes=["things:create"])
def create_thing(request):
    caller = request.bearer_claims["azp"]  # Client ID of the calling service
    return JsonResponse({"created": True, "by": caller}, status=201)
```

Before your view runs, the decorator checks that the token:

- was signed by your realm, and comes from exactly the issuer you gave;
- names your API in its audience (`aud`), so a token meant for another app is refused;
- hasn't expired, and is an access token, not an ID, refresh or logout token;
- has every scope you listed.

| Problem | Response |
| --- | --- |
| No token, a bad or expired token, or a token for another app | `401`, with a `WWW-Authenticate` header saying why |
| A valid token without a required scope | `403` |

The verified token's contents are in `request.bearer_claims`. The useful ones are `azp` (the calling client's ID), `sub` (the caller's account ID) and `scope`. The view is exempt from Django's CSRF check, because it's authenticated by the header and never by cookies.

If you use Django REST Framework, call the verifier yourself in an authentication class: `claims = verifier.verify(token, scopes=["things:create"])`. It raises `InvalidBearerToken`, or `InsufficientScope` for a missing scope.

### Keycloak set-up, done by a realm admin

Ask a realm admin to do this for each scope your API needs. You can't do it on the portal.

1. Create a **client scope** named after the permission, such as `things:create`, with **Include in token scope** on.
2. On that scope, add an **Audience** mapper whose included client audience is **your API's client**, with **Add to access token** on. Without it, every token is refused with 401, because `aud` doesn't name your API.
3. Add the scope to **each calling client** that should be allowed to call this endpoint, and to no others.
4. Turn on **Service accounts** for each calling client, so it can get tokens for itself.

### The calling service: get a token and call the API

The calling service uses the **client credentials** grant: it signs in as itself with its own Client ID and secret. No person is involved.

```python
import requests

TOKEN_URL = "https://gcu.service.security.gov.uk/realms/MY-APP/protocol/openid-connect/token"

def get_token():
    resp = requests.post(TOKEN_URL, data={
        "grant_type": "client_credentials",
        "client_id": CALLER_CLIENT_ID,
        "client_secret": CALLER_CLIENT_SECRET,
    }, timeout=10)
    resp.raise_for_status()
    return resp.json()["access_token"]   # valid for a few minutes: reuse it until near "expires_in"

resp = requests.post(
    "https://my-api.security.gov.uk/things/",
    headers={"Authorization": f"Bearer {get_token()}"},
    json={"name": "example"},
    timeout=10,
)
```

If the scope was added as **Optional** rather than **Default** on the calling client, also send `"scope": "things:create"` in the token request.

A token from a signed-in person, rather than a service, works the same way, as long as it was issued with your API in its audience and the scope.

## Run it locally and check it works

Develop against the **non-production** Keycloak, `https://gcu.nonprod.security.gov.uk`, never production.

1. **Get a development client.** Clients made from the portal only accept your real host. For `localhost`, ask a realm admin to add `https://localhost:8000/oidc/callback/` to your non-production client's redirect URIs, and `https://localhost:8000/logged-out/` to its post logout redirect URIs. Use whatever port you run on.
2. **Put the settings in a `.env` file** that git ignores:

    ```
    KEYCLOAK_BASE_URL=https://gcu.nonprod.security.gov.uk
    KEYCLOAK_REALM=MY-APP
    OIDC_RP_CLIENT_ID=my-app-client
    OIDC_RP_CLIENT_SECRET=<the non-production secret>
    ```

3. **Run the app:**

    ```sh
    python -m venv .venv && . .venv/bin/activate
    pip install -r requirements.txt
    set -a; . ./.env; set +a
    python manage.py migrate
    python manage.py check
    python manage.py runserver_plus --cert-file cert.pem 0.0.0.0:8000   # or any local HTTPS server
    ```

4. **Get yourself access.** Ask your app's admin to add you to `my-app-client-users` on the portal, then sign out of Keycloak and back in.

Then check each of these:

- [ ] Opening a protected page sends you to the Keycloak sign-in page, and back to your page once signed in.
- [ ] `request.user.username` is a long ID, not your email address.
- [ ] Someone who isn't in `my-app-client-users` is refused and lands on your no-access page, not in a redirect loop.
- [ ] **Sign out** returns you to `/logged-out/` (or the portal), and opening the app again asks you to sign in.
- [ ] On a deployed environment: signing out of the portal also ends your session in the app. Keycloak can't reach `localhost`, so this can't be tested locally.
- [ ] For an API: a call with no token gets 401, a token without the scope gets 403, and a correct token gets through.

**On an office network or VPN behind Zscaler,** HTTPS calls to Keycloak may fail with a certificate error, because Zscaler replaces Keycloak's certificate with its own. Point `REQUESTS_CA_BUNDLE` at a bundle that includes Zscaler's root certificate. Don't turn off `OIDC_VERIFY_SSL` except briefly, and never in a deployed environment.

## When something goes wrong

Most problems are a setting that doesn't exactly match Keycloak. Look in your app's log first: the package logs why it refused a sign-in, under the logger `oidc_common.auth`.

| What you see | Likely cause | Fix |
| --- | --- | --- |
| Keycloak page: "Invalid parameter: redirect_uri" | `/oidc/callback/` on your host isn't registered on the client exactly, or Django builds the wrong URL behind a load balancer | Check the registered URL, including `https` and the final `/`. Set `USE_X_FORWARDED_HOST` and `SECURE_PROXY_SSL_HEADER` |
| Keycloak page: "Invalid redirect uri" on sign-out | The post logout redirect URI isn't registered | Register `/logged-out/` on your host, or `PORTAL_URL` with `sso_only` |
| Signed in at Keycloak, but sent back to `/` or a redirect loop; log says `lacks client role 'access'` | The person isn't in `<your client>-users` | Your app's admin adds them on the portal; they sign out and back in. Set `LOGIN_REDIRECT_URL_FAILURE` to a public page |
| Log says `unverified email address` | Their Keycloak account's email isn't verified | They finish the verification email from `user-hub` |
| Sign-in fails on return with a state or session error | The session cookie didn't survive the trip to Keycloak | Use `SESSION_COOKIE_SAMESITE = "Lax"`, and HTTPS so a `Secure` cookie is sent |
| Error from the token endpoint: `unauthorized_client` or `invalid_client` | Wrong client secret or Client ID | Copy the secret into your secret store again; check which realm it belongs to |
| Error: PKCE code verifier missing or invalid | `OIDC_USE_PKCE` is off | Set `OIDC_USE_PKCE = True` |
| Certificate verify failed | Zscaler or a corporate proxy | Set `REQUESTS_CA_BUNDLE`, as in the local section |
| `ImproperlyConfigured: SSO_MODE is 'sso_only' but PORTAL_URL is not set` | As it says | Set `PORTAL_URL`, or use `SSO_MODE = "both"` |
| Signing out of the portal doesn't sign people out of your app | Keycloak can't reach `/oidc/backchannel-logout/`, or sessions aren't stored server-side | Check the back-channel URL on the client, that your app is reachable from Keycloak, and that you use database or cache sessions |
| API: every call gets 401 `Invalid audience` | No Audience mapper naming your API on the scope | A realm admin adds it (API set-up step 2) |
| API: 401 `Invalid issuer` | `issuer` doesn't match the token's realm exactly | Use `REALM_URL` with no trailing `/`, for the same realm and environment as the caller |
| API: 403 `missing scope` | The calling client doesn't have the scope | A realm admin adds it to the calling client, or the caller requests it with `scope=` |
| A change made in Keycloak or on the portal doesn't take effect | Tokens are only issued at sign-in | Sign out and back in; a service gets a new token |

## Reference

### Settings

| Setting | Required | Value |
| --- | --- | --- |
| `OIDC_RP_CLIENT_ID` | Yes | Your Client ID |
| `OIDC_RP_CLIENT_SECRET` | Yes | Your client secret, from a secret store |
| `REALM_URL` | Yes | `<Keycloak address>/realms/<realm>`, no trailing `/` |
| `OIDC_OP_AUTHORIZATION_ENDPOINT`, `OIDC_OP_TOKEN_ENDPOINT`, `OIDC_OP_USER_ENDPOINT`, `OIDC_OP_JWKS_ENDPOINT`, `OIDC_OP_LOGOUT_ENDPOINT` | Yes | `REALM_URL` + `/protocol/openid-connect/` + `auth`, `token`, `userinfo`, `certs`, `logout` |
| `OIDC_RP_SIGN_ALGO` | Yes | `"RS256"` |
| `OIDC_USE_PKCE` | Yes | `True` |
| `OIDC_STORE_ID_TOKEN` | Yes | `True` |
| `OIDC_VERIFY_SSL` | Yes | `True` |
| `SSO_MODE` | No | `"both"` (default) or `"sso_only"` |
| `PORTAL_URL` | With `sso_only` | The portal's signed-out page |
| `LOGIN_URL` | Recommended | `"oidc_authentication_init"` |
| `LOGIN_REDIRECT_URL` | Recommended | Where people land after signing in |
| `LOGIN_REDIRECT_URL_FAILURE` | Recommended | A public "no access" page |
| `OIDC_REQUIRED_ROLE` | No | Client role needed to sign in; default `"access"` |
| `OIDC_SESSION_MAX_AGE` | No | Seconds to keep sign-in records; default `36000` (10 hours) |

This guide is for version 0.4.0. The package's [README](../README.md) has the full detail, including upgrading from 0.2.

### Glossary

| Term | Meaning |
| --- | --- |
| Access token | Short-lived token saying what the holder may do. Sent to APIs as `Authorization: Bearer …` |
| Audience (`aud`) | Which apps a token is meant for. Your API refuses tokens that don't name it |
| Back-channel logout | Keycloak telling your app, server to server, that someone signed out |
| Client credentials | How a service gets a token for itself with its Client ID and secret, with no person involved |
| Client role | A role defined on one client, such as `access` on yours |
| Hub and spoke | Your app's realm (the spoke) sends people to `user-hub` to sign in, so everyone has one account across all realms |
| ID token | Token saying who signed in. Your app keeps it only to sign them out |
| Issuer (`iss`) | The realm that made a token: `REALM_URL` |
| PKCE | An extra check on the sign-in exchange that stops a stolen code being used. Keycloak requires it |
| Scope | A named permission carried in an access token, such as `things:create` |
| `sub` | A person's permanent ID in a realm. Your Django `username` |
