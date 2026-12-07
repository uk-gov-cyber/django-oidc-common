# Using only email verification

This guide is for developers of a Django app whose users sign in **only with a code sent to their email address**. They never have a password. They enter their address, Keycloak emails them an eight-digit code, and they type it in.

**Keycloak does all of that.** The email page, the code, the email itself and the checks all belong to Keycloak. Your app uses django-oidc-common exactly as a password app does, and never sees a code. What's different is:

- what you ask the Keycloak administrator for;
- a few settings;
- what you can rely on about the people who sign in;
- optionally, limiting it to certain email domains, and inviting people.

It assumes you know Django. [Signing users in.md](Signing%20users%20in.md) explains the package in more depth; this guide repeats what you need, so you can follow it on its own.

The example app is **visitors**: anyone with a `gov.uk` address can use it, without being invited. It's a real app, built from this guide and running at `https://visitors.isitdevops.com` against production Keycloak. Its repository, `visitors`, has the complete code, tests and server set-up; its settings add a few security headers to the ones here.

**Contents**

1. [How it works](#1-how-it-works)
2. [Choose how open your app is](#2-choose-how-open-your-app-is)
3. [Ask the Keycloak administrator](#3-ask-the-keycloak-administrator)
4. [Install the package](#4-install-the-package)
5. [Settings](#5-settings)
6. [URLs](#6-urls)
7. [Views and templates](#7-views-and-templates)
8. [Who has signed in](#8-who-has-signed-in)
9. [Optional: only let in certain email domains](#9-optional-only-let-in-certain-email-domains)
10. [Optional: invite people](#10-optional-invite-people)
11. [Tests](#11-tests)
12. [Try it](#12-try-it)
13. [When something goes wrong](#13-when-something-goes-wrong)
14. [Checklist](#14-checklist)

## 1. How it works

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Your app
    participant R as Keycloak: your realm (visitors)
    participant H as Keycloak: user-hub
    participant M as Their inbox
    B->>A: Opens a page that needs sign-in
    A-->>B: Go to /oidc/authenticate/
    B->>R: Sign-in request (with PKCE)
    R-->>B: Go to user-hub
    B->>H: "Sign in with your email address": jo@dsit.gov.uk
    H->>M: "Your sign-in code is 482913"
    B->>H: "Check your email": 482913
    opt First time, open app
        H->>H: Make their account; ask their first and last name
    end
    H-->>B: Back to your realm, then to your app
    B->>A: /oidc/callback/?code=…
    A->>R: Swap the code for tokens (with your client secret)
    A->>A: Has visitors-client/access? Signed in : "No access"
```

From your app's side, this is the same sign-in as every other app: a redirect to Keycloak and back to `/oidc/callback/`. The `code` in that address is the standard sign-in code, not the emailed one.

What Keycloak does for you:

| | |
|---|---|
| Codes | Eight digits, valid for 10 minutes unless the administrator sets otherwise, usable once, only in the browser that asked |
| Wrong codes | 3 per code, then a new code is needed. Repeated failures lock the account for a while, as wrong passwords do. If there are a lot of wrong codes across the whole service, Keycloak stops making new accounts for up to 80 minutes; people who already have one can still sign in |
| Too many emails | At most 5 codes per address per 15 minutes |
| Doesn't reveal who has an account | The pages look the same whether or not the address has one |
| New people (open apps) | Their account is made after they enter the code, not before. Keycloak asks their name once |
| Verified address | Entering the code proves they read that inbox, so the address you get is always verified |

## 2. Choose how open your app is

| | Existing accounts | Open |
|---|---|---|
| Who can sign in | People who already have a sign-in account (`user-hub`) and have been given access to your app | Anyone at the domains you choose, or anyone at all. **They don't need an account beforehand**: Keycloak makes one when they first enter a code |
| How people get access | An admin adds them to `visitors-client-users`, or your app invites them ([section 10](#10-optional-invite-people)) | Automatically: everyone who signs in has access |
| Typical use | An internal tool for named people, who shouldn't need a password | A service for anyone in government, or the public |

Even in the open option, Keycloak still keeps an account for each person: it can't sign anyone in without one. Nobody has to create it; it appears the first time they enter a code.

**The open option needs approval.** Because it lets anyone at the domains make an account, only realms the platform's owners have approved can use it, and only for the domains they approved. Ask for it with a reason, and the narrowest domains that will do. If it isn't approved, use existing accounts.

## 3. Ask the Keycloak administrator

The administrator sets up your realm and client by following keycloak-sso's `docs/Keycloak-Management/Setting up an app to sign in with an email code.md`. Send them this, filled in:

```
App name (realm):        visitors
App's address, non-production: (none: visitors runs on production only)
App's address, production:     https://visitors.isitdevops.com
Sign-in method:          email code
Open to new people:      yes            (or: no, existing accounts only)
Email domains:           gov.uk         (or: any address)
Ask for a code every time, even if already signed in to another app: no
Code lifetime:           10 minutes
Invites from the app:    no             (yes needs a hub client; see section 10)
Used from outside the office/VPN: yes
For local development:   https://localhost:8000 on the non-production client
```

They give you back:

| Value | Example |
|---|---|
| Keycloak address | `https://gcu.nonprod.security.gov.uk` (non-production), `https://gcu.service.security.gov.uk` (production) |
| Realm | `visitors` |
| Client ID | `visitors-client` |
| Client secret | One per environment, through your secret store. Never by email or chat |

They register these addresses on the client, which must match your app exactly:

- `https://<your app>/oidc/callback/`
- `https://<your app>/logged-out/`
- `https://<your app>/oidc/backchannel-logout/`

## 4. Install the package

In `requirements.txt`, pin a release:

```
django-oidc-common @ git+https://github.com/uk-gov-cyber/django-oidc-common.git@v0.4.0
```

Pin exact versions of what it installs too (`Django`, `mozilla-django-oidc`, `PyJWT[crypto]`, `requests`). Installing from a git URL needs `git`; the [README](../README.md) shows how in Docker.

## 5. Settings

A complete `settings.py` for the example. The Keycloak part is the same as for a password app; nothing in it says "email code", because that's decided in Keycloak.

```python
# visitors/settings.py
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise ImproperlyConfigured(f"Set the environment variable {name}.")
    return value


DEBUG = env("DJANGO_DEBUG", "False") == "True"
SECRET_KEY = env("DJANGO_SECRET_KEY", "dev-only" if DEBUG else None)
APP_HOST = env("APP_HOST", "localhost")  # e.g. visitors.isitdevops.com
ALLOWED_HOSTS = [APP_HOST]
CSRF_TRUSTED_ORIGINS = [f"https://{APP_HOST}"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "mozilla_django_oidc",
    "oidc_common",
    "visitors",
]

MIDDLEWARE = [
    "oidc_common.middleware.HealthCheckMiddleware",  # must be first: /healthz/
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "visitors.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    }
]

# Sessions must be stored on the server (the default, in the database), so
# that signing out elsewhere can end them.
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}

# --- Keycloak: your values -----------------------------------------------------
KEYCLOAK_BASE_URL = env("KEYCLOAK_BASE_URL", "https://gcu.nonprod.security.gov.uk").rstrip("/")
KEYCLOAK_REALM = env("KEYCLOAK_REALM", "visitors")      # your realm, never user-hub
OIDC_RP_CLIENT_ID = env("OIDC_RP_CLIENT_ID", "visitors-client")
OIDC_RP_CLIENT_SECRET = env("OIDC_RP_CLIENT_SECRET")    # from your secret store

# --- Keycloak's addresses: derived, don't change ----------------------------
REALM_URL = f"{KEYCLOAK_BASE_URL}/realms/{KEYCLOAK_REALM}"
OIDC_OP_AUTHORIZATION_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/auth"
OIDC_OP_TOKEN_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/token"
OIDC_OP_USER_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/userinfo"
OIDC_OP_JWKS_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/certs"
OIDC_OP_LOGOUT_ENDPOINT = f"{REALM_URL}/protocol/openid-connect/logout"

# --- How sign-in behaves -----------------------------------------------------
OIDC_RP_SIGN_ALGO = "RS256"
OIDC_RP_SCOPES = "openid email profile"
OIDC_USE_PKCE = True        # Keycloak requires it
OIDC_STORE_ID_TOKEN = True  # needed to sign out of Keycloak
OIDC_VERIFY_SSL = True
SSO_MODE = "both"           # not on the portal: signing out lands on /logged-out/
# Keep this even for an open app, where everyone gets the role: it stops people
# who signed in to another app's realm getting in.
OIDC_REQUIRED_ROLE = "access"

AUTHENTICATION_BACKENDS = ("oidc_common.auth.KeycloakOIDCBackend",)
LOGIN_URL = "oidc_authentication_init"
LOGIN_REDIRECT_URL = "home"
LOGIN_REDIRECT_URL_FAILURE = "/no-access/"  # a path, and a page that doesn't need sign-in

# --- HTTPS (behind a load balancer or proxy that ends it) -----------------------
USE_X_FORWARDED_HOST = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SAMESITE = "Lax"  # the sign-in callback needs the cookie
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG

LANGUAGE_CODE = "en-gb"
TIME_ZONE = "Europe/London"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Refused sign-ins are logged by oidc_common.auth, with the reason.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
}
```

Set per environment, never in code:

| Variable | Non-production | Production |
|---|---|---|
| `KEYCLOAK_BASE_URL` | `https://gcu.nonprod.security.gov.uk` | `https://gcu.service.security.gov.uk` |
| `OIDC_RP_CLIENT_SECRET` | The non-production secret | The production secret |
| `APP_HOST` | Your non-production host | Your production host |
| `DJANGO_SECRET_KEY` | A random value | A different random value |

## 6. URLs

```python
# visitors/urls.py
from django.urls import include, path

from . import views

urlpatterns = [
    path("oidc/", include("mozilla_django_oidc.urls")),  # /oidc/authenticate/, /oidc/callback/
    path("", include("oidc_common.urls")),               # /logout/, /logged-out/, /oidc/backchannel-logout/
    path("", views.start, name="start"),                 # public: "Sign in with your email"
    path("home/", views.home, name="home"),              # needs sign-in
    path("no-access/", views.no_access, name="no_access"),
]
```

## 7. Views and templates

### Views

```python
# visitors/views.py
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render


def start(request):
    """A public start page, so people know they'll be emailed a code."""
    if request.user.is_authenticated:
        return redirect("home")
    return render(request, "start.html")


@login_required  # anyone not signed in goes to Keycloak and back
def home(request):
    return render(request, "home.html")


def no_access(request):
    """Where a refused sign-in lands. Must not need sign-in, or the browser loops."""
    return render(request, "no_access.html", status=403)
```

A start page is optional: any page with `@login_required` sends people to sign in. It helps because the code goes to their inbox, so it's worth telling them before they leave your site.

### Templates

`templates/base.html`. The package's `/logged-out/` page extends it and fills `title` and `content`:

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{% block title %}Visitors{% endblock %}</title>
</head>
<body>
  {% for message in messages %}<p role="status">{{ message }}</p>{% endfor %}
  {% block content %}{% endblock %}
</body>
</html>
```

`templates/start.html`:

```html
{% extends "base.html" %}
{% block content %}
  <h1>Visitors</h1>
  <p>Sign in with your email address. We'll email you a code: you don't need a password.</p>
  <p><a href="{% url 'oidc_authentication_init' %}">Sign in</a></p>
{% endblock %}
```

`templates/home.html`. Signing out is always a POST:

```html
{% extends "base.html" %}
{% block content %}
  <h1>Welcome, {{ user.first_name }}</h1>
  <p>You're signed in as {{ user.email }}.</p>
  <form action="{% url 'logout' %}" method="post">
    {% csrf_token %}
    <button type="submit">Sign out</button>
  </form>
{% endblock %}
```

`templates/no_access.html`:

```html
{% extends "base.html" %}
{% block title %}No access - Visitors{% endblock %}
{% block content %}
  <h1>You can't use this service</h1>
  <p>You signed in, but you haven't been given access to Visitors.</p>
  <p><a href="{% url 'oidc_authentication_init' %}">Try again</a></p>
{% endblock %}
```

In an open app everyone has access, so people only see this page if something is wrong (section 13), or if you refuse them yourself (section 9).

Then:

```sh
python manage.py migrate   # the package's one table, and Django's sessions
python manage.py check     # oidc_common.W001/W002 warn about risky settings
```

## 8. Who has signed in

`request.user` is an ordinary Django user, made the first time each person signs in:

| Field | Holds | Notes for email-code apps |
|---|---|---|
| `username` | Their Keycloak ID, e.g. `3f1c…a9e2` | **Use this to link your data to a person.** It never changes, and it isn't their email address |
| `email` | Their email address | Always verified: they've just read a code sent to it. Use it for display and contact, never as a key |
| `first_name`, `last_name` | Their name | Someone new to an open app typed it on Keycloak's page after their first code |

Link your own records with a foreign key to the user, as usual:

```python
# visitors/models.py
from django.conf import settings
from django.db import models


class Visit(models.Model):
    host = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    visitor_name = models.CharField(max_length=200)
    date = models.DateField()
```

Things you can rely on, and can't:

- **The email address is verified.** But anyone who reads that inbox can sign in as that person. That's what email-only sign-in means; don't use it for anything that needs more.
- **There's no password to reset.** Don't build "forgot password" pages or links: there's nothing to forget.
- **A session lasts until they sign out** or it expires. Signing in again needs a new code, unless they're still signed in to Keycloak through another app.
- **Access is checked at sign-in only.** If an admin removes someone's access, they keep their current session until it ends.

## 9. Optional: only let in certain email domains

The administrator's `domains` setting stops other addresses getting a code. But by default, someone already signed in to Keycloak for another app gets into yours without a code, whatever their address. So if your app must only ever let in certain domains, check in the app too. Alternatively, ask the administrator for "a code every time" (`reuse_session = false`).

Refuse them at sign-in, in the backend, so they never get a session:

```python
# visitors/auth.py
import logging

from django.conf import settings
from oidc_common.auth import KeycloakOIDCBackend

logger = logging.getLogger(__name__)


class Backend(KeycloakOIDCBackend):
    """The package's checks, plus: only addresses at ALLOWED_EMAIL_DOMAINS or their subdomains."""

    def verify_claims(self, claims):
        if not super().verify_claims(claims):  # keep the package's checks first
            return False
        domain = (claims.get("email") or "").rpartition("@")[2].lower()
        if any(domain == d or domain.endswith("." + d) for d in settings.ALLOWED_EMAIL_DOMAINS):
            return True
        logger.warning("sign-in refused: sub %s has an address outside the allowed domains", claims.get("sub"))
        return False
```

```python
# settings.py
AUTHENTICATION_BACKENDS = ("visitors.auth.Backend",)
ALLOWED_EMAIL_DOMAINS = ["gov.uk"]  # the same as the administrator's domains
```

Someone refused lands on `LOGIN_REDIRECT_URL_FAILURE`, your no-access page. Match on whole domains, as above: `endswith("gov.uk")` without the dot would let in `notgov.uk`.

## 10. Optional: invite people

Only for **existing accounts** apps that add their own users. An open app doesn't need invites: people just sign in.

Inviting uses `oidc_common.users`, set up as in [Adding standalone app accounts to Keycloak.md](Adding%20standalone%20app%20accounts%20to%20Keycloak.md). The administrator must also set your app up for self-service (two client secrets, a hub client, your server's address). There's one difference for email-code apps. The invite email normally asks people to verify their address **and set a password**, which they'll never use. So build the invite code yourself, asking only for verification:

```python
# visitors/keycloak_users.py
from functools import cache

from django.conf import settings
from oidc_common.users import AdminApi, AppUsers, DirectHub


@cache
def app_users():
    """One per process: it keeps its Keycloak tokens until they expire."""
    common = {
        "token_url": settings.KEYCLOAK_BASE_URL,
        "admin_url": settings.KEYCLOAK_ADMIN_URL,
        "verify": settings.OIDC_VERIFY_SSL,
    }
    realm = AdminApi(
        realm=settings.KEYCLOAK_REALM,
        client_id=settings.OIDC_RP_CLIENT_ID,
        client_secret=settings.OIDC_RP_CLIENT_SECRET,
        **common,
    )
    hub = DirectHub(
        AdminApi(
            realm="user-hub",
            client_id=settings.OIDC_HUB_CLIENT_ID,
            client_secret=settings.OIDC_HUB_CLIENT_SECRET,
            **common,
        ),
        managed_group=settings.OIDC_HUB_MANAGED_GROUP,
        setup_actions=("VERIFY_EMAIL",),  # no password: they sign in with a code
    )
    return AppUsers(realm, settings.OIDC_RP_CLIENT_ID, hub)
```

Then `app_users().invite(email, first_name, last_name)` and `app_users().remove(user_id)` work as that guide describes. Word your messages for codes:

```python
from oidc_common.users import ALREADY, GRANTED, INVITED, REINVITED

INVITE_MESSAGES = {
    INVITED: "{email} can now sign in with a code sent to their email. We've emailed them to verify their address.",
    REINVITED: "{email} hadn't verified their address yet, so we've emailed them again. They can also just sign in.",
    GRANTED: "{email} can now sign in with a code sent to their email. No email was sent: tell them yourself.",
    ALREADY: "{email} could already use Visitors. Nothing changed.",
}
```

Invited people don't have to open that email: signing in with a code verifies their address anyway.

## 11. Tests

Your tests never call Keycloak, and can't reach its email or code pages. Test what your app controls: where sign-in goes, what needs sign-in, and your own checks.

```python
# tests/test_sign_in.py
import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from visitors.auth import Backend

PERSON = {"sub": "3f1c0000-0000-0000-0000-00000000a9e2", "email": "jo@dsit.gov.uk",
          "email_verified": True, "given_name": "Jo", "family_name": "Bloggs"}


def test_sign_in_goes_to_the_apps_realm_with_pkce(client, settings, db):
    response = client.get(reverse("oidc_authentication_init"))
    assert response.status_code == 302
    assert response["Location"].startswith(f"{settings.KEYCLOAK_BASE_URL}/realms/visitors/")
    assert "client_id=visitors-client" in response["Location"]
    assert "code_challenge_method=S256" in response["Location"]


def test_pages_need_sign_in_except_the_public_ones(client, db):
    assert client.get("/home/")["Location"].startswith(reverse("oidc_authentication_init"))
    assert client.get("/").status_code == 200
    assert client.get("/no-access/").status_code == 403


def test_signed_in_person_is_greeted(client, db):
    user = get_user_model().objects.create_user(username=PERSON["sub"], email=PERSON["email"], first_name="Jo")
    client.force_login(user, backend="visitors.auth.Backend")
    assert "Welcome, Jo" in client.get("/home/").content.decode()


@pytest.mark.parametrize(("email", "allowed"), [
    ("jo@dsit.gov.uk", True), ("jo@gov.uk", True),
    ("jo@notgov.uk", False), ("jo@gov.uk.example.com", False), ("jo@example.com", False),
])
def test_only_allowed_domains_get_in(settings, email, allowed):  # section 9 only
    settings.ALLOWED_EMAIL_DOMAINS = ["gov.uk"]
    assert Backend().verify_claims({**PERSON, "email": email}) is allowed


def test_unverified_addresses_are_still_refused(settings):  # the package's own check survives
    settings.ALLOWED_EMAIL_DOMAINS = ["gov.uk"]
    assert Backend().verify_claims({**PERSON, "email_verified": False}) is False
```

Run them with `pytest` and `pytest-django`, with a test settings module that sets `OIDC_RP_CLIENT_SECRET` and `DJANGO_SECRET_KEY` to dummy values. If you invite people, mock `app_users()` as in the invite guide's step 9.

## 12. Try it

Use **non-production** Keycloak, with an address whose inbox you can read.

**Locally:** the non-production client must accept `https://localhost:8000/oidc/callback/` and `https://localhost:8000/logged-out/` (you asked for them in section 3).

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export KEYCLOAK_BASE_URL=https://gcu.nonprod.security.gov.uk
export OIDC_RP_CLIENT_SECRET='<the non-production secret>'
export DJANGO_DEBUG=True
python manage.py migrate
python manage.py runserver_plus --cert-file cert.pem 0.0.0.0:8000   # or any local HTTPS server
```

Then check each of these:

- [ ] `https://localhost:8000/home/` sends you to **"Sign in with your email address"**. There's no password box.
- [ ] Enter your address. **"Check your email"** appears, and an email **"Your sign-in code"** arrives, usually within a minute.
- [ ] Enter the code. If you're new to an open app, Keycloak asks your name, once. You land on `/home/` with your name and address.
- [ ] `request.user.username` is a long ID, not your address.
- [ ] A wrong code says **"That code isn't right"**. After 3, you need a new code: **"Send a new code"**.
- [ ] **Sign out** lands on `/logged-out/`. Opening `/home/` again asks for an address and a new code.
- [ ] With section 9: someone at another domain lands on your no-access page, and your log says `outside the allowed domains`.
- [ ] Existing accounts only: someone without access lands on your no-access page, and your log says `lacks client role 'access'`.

On an office network behind Zscaler, set `REQUESTS_CA_BUNDLE` to a bundle with Zscaler's root certificate if calls to Keycloak fail with a certificate error.

## 13. When something goes wrong

Look in your app's log first: refused sign-ins are logged by `oidc_common.auth` with the reason. What Keycloak did is in its events, which the administrator can see.

| What you see | Likely cause | What to do |
|---|---|---|
| A password page, not "Sign in with your email address" | Your realm isn't set to email codes, or you're pointing at the wrong realm or environment | Check `KEYCLOAK_REALM` and `KEYCLOAK_BASE_URL`; ask the administrator to check the realm's `sign_in` |
| No email arrives | Delays at GOV.UK Notify; or the address may not sign in. Existing-accounts apps send nothing to addresses with no account; open apps only to the allowed domains | Wait a minute and use **Send a new code**. Check the address can sign in. Non-production Notify in trial mode only sends to its guest list: ask the administrator |
| "You can't sign in to this service with that email address" | The address isn't at one of the realm's domains | Use an allowed address, or ask the administrator to change `domains` |
| "We've sent too many codes to this address" | 5 codes in 15 minutes | Wait 20 minutes; use the newest code |
| "Too many wrong codes for this address" | 10 wrong codes in 15 minutes | Wait 20 minutes |
| A **new** person gets no email on an open app, but people with accounts do | Keycloak has paused new accounts after a lot of wrong codes across the service, which looks like someone guessing | It resumes within 80 minutes. Tell the administrator; the alarm will already have told them |
| "That code has expired" | Older than the code lifetime | **Send a new code** |
| Lands on your no-access page; log says `lacks client role 'access'` | Existing accounts: they haven't been given access. Open: `default_roles` lacks the access role | Add them to `visitors-client-users`; or ask the administrator to check `default_roles` |
| Lands on your no-access page; log says `outside the allowed domains` | Your section 9 check | As intended, if their address isn't allowed |
| Keycloak: "Invalid parameter: redirect_uri" | Your `/oidc/callback/` isn't registered exactly, or Django builds the wrong address behind a proxy | Check the registered address; set `USE_X_FORWARDED_HOST` and `SECURE_PROXY_SSL_HEADER` |
| Sign-in fails on return with a state or session error | The session cookie didn't survive the trip | `SESSION_COOKIE_SAMESITE = "Lax"`, and HTTPS |
| `invalid_client` or `unauthorized_client` | Wrong client secret, or another environment's | Copy the right secret into your secret store |
| Someone got in without a code | They were already signed in to Keycloak through another app | Expected. If your app must always ask, ask the administrator for a code every time |

## 14. Checklist

- [ ] The administrator has set up the realm with email codes, and given you the realm, Client ID and both environments' secrets.
- [ ] `requirements.txt` pins `django-oidc-common` and its dependencies.
- [ ] Settings: `KEYCLOAK_REALM` is your realm, `OIDC_USE_PKCE = True`, `OIDC_REQUIRED_ROLE = "access"`, and `LOGIN_REDIRECT_URL_FAILURE` is a public page.
- [ ] The secret comes from your secret store, never from code or git.
- [ ] Sessions are stored on the server, which is the default.
- [ ] URLs include `mozilla_django_oidc.urls` under `oidc/` and `oidc_common.urls`.
- [ ] A `base.html` with `title` and `content` blocks; sign-out is a POST form.
- [ ] Your data is keyed on the user (`username`), never on the email address.
- [ ] No password-related pages.
- [ ] If domains matter to your app, the section 9 check.
- [ ] If you invite people, `setup_actions=("VERIFY_EMAIL",)`.
- [ ] Tests pass; `python manage.py check` has no `oidc_common` warnings.
- [ ] Tried in non-production: sign in, wrong code, sign out.
