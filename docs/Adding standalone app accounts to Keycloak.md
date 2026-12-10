# Adding standalone app accounts to Keycloak

This guide is for developers of a **standalone app**: a Django app with a Keycloak realm of its own, which isn't on the portal and needs to add and remove its own users. For example, it might provision people from its own records, or have its own "invite a colleague" page.

It assumes:

- sign-in already works, as in [Signing users in.md](Signing%20users%20in.md);
- a Keycloak admin has set the app up as a self-service app, as in `keycloak-sso/docs/Keycloak-Management/Adding a standalone app and realm to Keycloak.md`, and given you the names and two secrets listed in [Settings](#2-settings).

The examples use the realm `my-app`, the client `my-app-client` and the hub client `my-app-hub`. Use your own.

**Contents**

1. [What the app needs to do](#part-1-what-the-app-needs-to-do)
2. [How to do it with the shared code](#part-2-how-to-do-it-with-the-shared-code)

# Part 1: What the app needs to do

## Accounts, in brief

Every person has two accounts, and the app needs both to exist and be linked before the person can get in:

| Account | Realm | What it's for |
|---|---|---|
| Their **sign-in** | `user-hub` | Their password and email address. One per person, shared by every app |
| Their **app account** | `my-app` | What your app sees: its ID is `request.user.username`. Being in the group `my-app-client-users` is what lets them in |

The two are **linked**: Keycloak records that the `my-app` account belongs to that `user-hub` sign-in. When someone signs in to your app, Keycloak sends them to `user-hub`, then back with their linked `my-app` account.

When people are invited on the portal, the portal does all of this. Your app isn't on the portal, so it does it itself, by calling Keycloak's Admin API. The shared code, `oidc_common.users`, makes those calls; you call one method.

## Inviting someone

Your app decides **whether** to invite. The shared code does the Keycloak part:

```mermaid
sequenceDiagram
    participant App as Your app's backend
    participant Hub as Keycloak: user-hub
    participant Realm as Keycloak: my-app
    participant Person
    App->>Realm: Do they already have a my-app account?
    alt They do
        App->>Realm: Add them to my-app-client-users (if not already in it)
    else They don't
        App->>Hub: Find their sign-in by email
        opt They have none
            App->>Hub: Create one (unverified, no password)
        end
        App->>Realm: Create their my-app account, in my-app-client-users
        App->>Realm: Link it to their sign-in
        opt Their sign-in isn't set up yet
            App->>Hub: Send the set-up email
            Hub-->>Person: "Verify your address and set a password"
        end
    end
```

If a step fails, everything that invite created is deleted again, so a failed invite leaves nothing half-made.

Someone invited who **already has a working sign-in** (they use another app) gets no email: they can sign in to your app straight away. Tell them yourself if they need to know.

Someone **new** gets an email from Keycloak. Once they've verified their address and set a password, they can sign in to your app.

### What your app must do around an invite

The shared code checks nothing about who's asking. Your app must:

1. **Decide who may invite.** For example, only the app's admins, or only a back-end job. Check it on every request.
2. **Decide who may be invited.** For example, only addresses at certain domains. Anyone invited gets a sign-in.
3. **Record it:** who asked, who was invited, when and the outcome. Keycloak also records the change, but only as "the app's service account did it".
4. **Tell the person asking what happened.** There are four outcomes: emailed, emailed again, given access with no email, or already had access.

## Removing someone

The shared code:

1. **refuses** if the person is an admin of the app. Only a Keycloak admin changes admins;
2. **takes them out** of `my-app-client-users`, so they can't sign in to your app again;
3. **deletes their `my-app` account**, unless it's in another group too;
4. **leaves their `user-hub` sign-in alone**, because other apps may use it.

Keycloak only checks access at sign-in, so someone already signed in to your app **stays signed in** until their session ends. Your app must:

1. **Decide who may remove**, and record it, as for invites.
2. **End their sessions in your app** at once, and stop their Django user being used. [Step 6](#6-remove-someone) shows how.
3. **Deal with their data in your app**: keep it, hand it over or delete it, as your service needs.

## What your app can't do

These are deliberately out of the app's reach. A Keycloak admin does them in the admin console:

- make someone an admin, or stop them being one;
- remove, edit or delete an admin's account;
- delete anyone's `user-hub` sign-in;
- change the app's client, its secret, or the realm.

## Keep the secrets safe

The app holds two secrets. The `user-hub` one is the more dangerous: with it, someone could read every person's name and email address, and delete or take over the sign-ins your app created. Keep both in AWS Secrets Manager, never in code, logs or environment files committed to git, and rotate them if you think they've leaked.

# Part 2: How to do it with the shared code

## 1. Install

You need `django-oidc-common` **0.4.0 or later**. In `requirements.txt`:

```
django-oidc-common @ git+https://github.com/uk-gov-cyber/django-oidc-common.git@v0.4.0
```

There are no new dependencies and no migrations.

## 2. Settings

Add these to the settings you already have for sign-in (`KEYCLOAK_BASE_URL`, `KEYCLOAK_REALM`, `OIDC_RP_CLIENT_ID`, `OIDC_RP_CLIENT_SECRET`, `OIDC_VERIFY_SSL`):

```python
# settings.py
# --- Inviting and removing users (oidc_common.users) ------------------
# The Admin API's hostname. Not the same as KEYCLOAK_BASE_URL.
KEYCLOAK_ADMIN_URL = os.environ.get("KEYCLOAK_ADMIN_URL", "https://gcuadmins.gcu.service.security.gov.uk")
OIDC_HUB_CLIENT_ID = os.environ.get("OIDC_HUB_CLIENT_ID", "my-app-hub")
OIDC_HUB_CLIENT_SECRET = os.environ["OIDC_HUB_CLIENT_SECRET"]  # from your secret store
OIDC_HUB_MANAGED_GROUP = os.environ.get("OIDC_HUB_MANAGED_GROUP", "my-app-client-managed")
```

| Setting | What it is | Example |
|---|---|---|
| `KEYCLOAK_BASE_URL` | Where tokens come from (already set) | `https://gcu.service.security.gov.uk` |
| `KEYCLOAK_ADMIN_URL` | Where Admin API calls go | `https://gcuadmins.gcu.service.security.gov.uk` |
| `KEYCLOAK_REALM` | Your realm (already set) | `my-app` |
| `OIDC_RP_CLIENT_ID`, `OIDC_RP_CLIENT_SECRET` | Your client (already set). Its service account makes the changes in your realm | `my-app-client` |
| `OIDC_HUB_CLIENT_ID`, `OIDC_HUB_CLIENT_SECRET` | Your hub client, in `user-hub` | `my-app-hub` |
| `OIDC_HUB_MANAGED_GROUP` | The `user-hub` group your sign-ins go in | `my-app-client-managed` |
| `KEYCLOAK_HUB_REALM` | Optional. Defaults to `"user-hub"` | |
| `KEYCLOAK_HUB_IDP_ALIAS` | Optional. Defaults to `"hub"` | |

Ask the Keycloak admin for the non-production values of `KEYCLOAK_BASE_URL` and `KEYCLOAK_ADMIN_URL`.

**Network:** the Admin API hostname only accepts calls from addresses on its allow-list. Your app's calls come from your VPC's NAT gateway addresses, which the Keycloak admin adds for your realm and `user-hub`. From anywhere else, including your laptop, every call fails with CloudFront's "Request blocked" page.

## 3. Create it once

```python
# myapp/keycloak_users.py
from functools import cache

from oidc_common.users import AppUsers


@cache
def app_users():
    """One per process: it keeps its Keycloak tokens until they expire."""
    return AppUsers.from_settings()
```

Don't build it per request. Each one fetches its own tokens, and Keycloak's token endpoint is rate-limited.

## 4. Decide who may invite and remove

The shared code doesn't check who's asking. Two common ways:

**Your own table.** Keep a list of who may manage users, keyed on `request.user.username` (the person's Keycloak ID, which never changes).

**The app's Keycloak admins.** If the Keycloak admin gave the admins group the client role `admin` (optional in their guide), your app can see it at sign-in. Record it on the Django user, for example in `is_staff`:

```python
# myapp/auth.py
from oidc_common.auth import KeycloakOIDCBackend, client_roles


class Backend(KeycloakOIDCBackend):
    def get_or_create_user(self, access_token, id_token, payload):
        user = super().get_or_create_user(access_token, id_token, payload)
        if user is not None:
            is_admin = "admin" in client_roles(access_token, self.OIDC_RP_CLIENT_ID)
            if user.is_staff != is_admin:
                user.is_staff = is_admin
                user.save(update_fields=["is_staff"])
        return user
```

```python
# settings.py: in place of oidc_common.auth.KeycloakOIDCBackend
AUTHENTICATION_BACKENDS = (
    "myapp.auth.Backend",
    "django.contrib.auth.backends.ModelBackend",
)
```

It's checked at each sign-in, so a change in Keycloak reaches the app the next time the person signs in.

Then protect the pages that invite and remove with a decorator of your own. Don't use Django's `staff_member_required`: it sends people to the Django admin's sign-in page, which a Keycloak-only app doesn't have.

```python
# myapp/permissions.py
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied


def app_admin_required(view):
    """Signed in, and one of the app's admins; otherwise 403."""
    @wraps(view)
    @login_required
    def wrapper(request, *args, **kwargs):
        if not request.user.is_staff:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapper
```

Only use `client_roles()` like this, on the token the backend has just fetched; never on a token from a request header.

## 5. Invite someone

```python
# myapp/views.py
import logging

from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from oidc_common.users import (
    ALREADY, GRANTED, INVITED, REINVITED, KeycloakError, UserAdminError,
)

from .keycloak_users import app_users
from .permissions import app_admin_required

audit = logging.getLogger("myapp.audit")

ALLOWED_DOMAINS = ("dsit.gov.uk", "cabinetoffice.gov.uk")

MESSAGES = {
    INVITED: "{email} has been emailed a link to set up their sign-in.",
    REINVITED: "{email} hadn't finished setting up their sign-in, so they've been emailed again.",
    GRANTED: "{email} already had a sign-in, and can now use this app. No email was sent.",
    ALREADY: "{email} could already use this app. Nothing changed.",
}


@app_admin_required  # step 4: only the app's admins
@require_POST
def invite(request):
    email = request.POST.get("email", "").strip().lower()
    first = request.POST.get("first_name", "").strip()
    last = request.POST.get("last_name", "").strip()

    if not email.endswith(tuple("@" + d for d in ALLOWED_DOMAINS)):
        messages.error(request, "You can only invite people with a government address we allow.")
        return redirect("people")

    try:
        result = app_users().invite(email, first, last)
    except UserAdminError as e:
        # Refused for a reason the person asking can fix. The message is safe to show.
        messages.error(request, str(e))
        return redirect("people")
    except KeycloakError as e:
        # Keycloak refused or failed. Don't show the detail; log it.
        audit.error("invite %s by %s failed: %s", email, request.user.username, e)
        messages.error(request, "Something went wrong. Nothing was changed. Try again later.")
        return redirect("people")

    audit.info("invite %s (%s) by %s: %s", email, result.user_id, request.user.username, result.outcome)
    messages.success(request, MESSAGES[result.outcome].format(email=email))
    return redirect("people")
```

`invite(email, first_name, last_name)` returns an `InviteResult`:

- `result.user_id`: the person's ID in your realm. It's the `username` their Django user gets when they first sign in, so you can link your own records to them before then.
- `result.outcome`: one of these:

| Outcome | What happened | Email sent? |
|---|---|---|
| `INVITED` | New sign-in made, and access given | Yes: verify their address and set a password |
| `REINVITED` | They had a sign-in they'd never set up. Access given | Yes, again |
| `GRANTED` | They already had a working sign-in. Access given | No |
| `ALREADY` | They already had access. Nothing changed | No |

It raises:

- `UserAdminError` when it refuses: an invalid address, a missing name, or a sign-in that has a password but an unverified address. That last one may not belong to the inbox owner, so it's never linked; the message tells the person what to do. `str(e)` is safe to show.
- `KeycloakError` when Keycloak refuses or fails. It has `e.method`, `e.path`, `e.status` and `e.detail`. Log it; don't show it.

Either way, anything the call created has already been deleted again.

**From a back-end job**, the same call works with no request: for example, a management command that reads your records and invites anyone new.

```python
# myapp/management/commands/sync_users.py
from django.core.management.base import BaseCommand

from myapp.keycloak_users import app_users
from myapp.models import Person


class Command(BaseCommand):
    help = "Give everyone in our records access to the app."

    def handle(self, *args, **options):
        users = app_users()
        for person in Person.objects.filter(keycloak_id=""):
            result = users.invite(person.email, person.first_name, person.last_name)
            person.keycloak_id = result.user_id
            person.save(update_fields=["keycloak_id"])
            self.stdout.write(f"{person.email}: {result.outcome}")
```

## 6. Remove someone

`remove(user_id)` takes the person's ID in your realm: `result.user_id` from the invite, or `user.username` of their Django user.

```python
# myapp/views.py (continued)
from django.contrib.auth import get_user_model
from django.contrib.sessions.backends.db import SessionStore

from oidc_common.models import OIDCSession
from oidc_common.users import DELETED, NOT_MEMBER, REMOVED


def end_sessions(user_id):
    """Sign them out of this app now. Keycloak only checks access at sign-in."""
    rows = OIDCSession.objects.filter(sub=user_id)
    for row in rows:
        SessionStore(session_key=row.session_key).delete()
    rows.delete()


@app_admin_required
@require_POST
def remove(request, user_id):
    try:
        outcome = app_users().remove(user_id)
    except UserAdminError as e:  # they're an admin of the app
        messages.error(request, str(e))
        return redirect("people")
    except KeycloakError as e:
        audit.error("remove %s by %s failed: %s", user_id, request.user.username, e)
        messages.error(request, "Something went wrong. Try again later.")
        return redirect("people")

    end_sessions(user_id)
    get_user_model().objects.filter(username=user_id).update(is_active=False)
    audit.info("remove %s by %s: %s", user_id, request.user.username, outcome)
    messages.success(request, "They can no longer use this app.")
    return redirect("people")
```

| Outcome | What happened |
|---|---|
| `DELETED` | Access taken away, and their `my-app` account deleted |
| `REMOVED` | Access taken away. Their `my-app` account is kept, because it's in another group |
| `NOT_MEMBER` | They didn't have access. Nothing changed |

It raises `UserAdminError` for an admin of the app, and `KeycloakError` as for invites.

`end_sessions()` uses the session store `oidc_common` itself uses for back-channel logout (`django.contrib.sessions.backends.db`). If your app uses a different `SESSION_ENGINE`, import its `SessionStore` instead.

Setting `is_active=False` stops the old Django user being used. If you invite the same person again later, they get a **new** `my-app` account with a new ID, so a new Django user. Move or link their data yourself if you need to.

## 7. List who has access

```python
for person in app_users().members():
    print(person["id"], person["email"], person.get("firstName"), person.get("lastName"))
```

Each item has `id`, `username`, `email`, `firstName` and `lastName`. Admins are listed too, as they're in the users group as well. It reads every page from Keycloak, so cache it if you show it often.

## 8. Optional: send people back to the app after set-up

By default, when someone new finishes setting up their sign-in from the email, they land on `user-hub`'s plain "Your account has been updated" page. To show a **« Back to application »** link to your app instead:

1. Ask the Keycloak admin to register your app's address as a redirect URI on your hub client (`my-app-hub`). It must match exactly.
2. Build `AppUsers` yourself, so you can pass the two extra arguments to `DirectHub`:

```python
# myapp/keycloak_users.py
from functools import cache

from django.conf import settings

from oidc_common.users import AdminApi, AppUsers, DirectHub


@cache
def app_users():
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
        email_client_id=settings.OIDC_HUB_CLIENT_ID,
        email_redirect_uri="https://my-app.gcu.service.security.gov.uk/",
    )
    return AppUsers(realm, settings.OIDC_RP_CLIENT_ID, hub)
```

If the address isn't registered, Keycloak refuses to send the email. The invite then fails with a `KeycloakError` (400) and is undone, so try it once in non-production.

`DirectHub` also takes `setup_actions` (default `("VERIFY_EMAIL", "UPDATE_PASSWORD")`) and `setup_lifespan` in seconds: how long the email's link works. The default is 7 days.

**If your app's people sign in with a code sent by email** (keycloak-sso's `docs/Keycloak-Management/Setting up an app to sign in with an email code.md`), they never need a password. Pass `setup_actions=("VERIFY_EMAIL",)`, so the invite email only asks them to verify their address. They can also skip the email and sign in with a code, which verifies it anyway. [Using only email verification.md](Using%20only%20email%20verification.md) has a complete example.

## 9. Test it

**Unit tests:** replace `app_users()` with a mock, so tests never call Keycloak:

```python
from unittest import mock

from oidc_common.users import INVITED, InviteResult


def test_invite(client, admin_user):
    client.force_login(admin_user)
    fake = mock.Mock()
    fake.invite.return_value = InviteResult("abc-123", INVITED)
    with mock.patch("myapp.views.app_users", return_value=fake):
        client.post("/people/invite/", {"email": "jo@dsit.gov.uk", "first_name": "Jo", "last_name": "Bloggs"})
    fake.invite.assert_called_once_with("jo@dsit.gov.uk", "Jo", "Bloggs")
```

**Against Keycloak:** use non-production, from your deployed app (its NAT addresses are the ones allowed). Invite an address you can read, follow the email, sign in, then remove yourself. Check that you're signed out of the app and can't sign in again.

The Keycloak admin will already have run `keycloak-sso/scripts/self_service_check.py` for your realm, which proves the permissions themselves.

## 10. When something goes wrong

| What you see | Likely cause | What to do |
|---|---|---|
| `KeycloakError` 403 whose `detail` is an HTML page ("Request blocked", CloudFront) | The call came from an address not on the admin hostname's allow-list | Check your NAT addresses with the Keycloak admin. They change if the NAT gateway is replaced |
| `KeycloakError` on `token`, 401, "unauthorized_client" or "invalid client credentials" | Wrong client ID or secret, or the wrong realm for it | `OIDC_RP_CLIENT_*` are for your realm, `OIDC_HUB_CLIENT_*` for `user-hub` |
| `KeycloakError` 403, JSON body | Keycloak refused: the realm isn't set up as self-service, or not fully | Ask the Keycloak admin to run `self_service_check.py` for your realm |
| `UserAdminError`: "Group … doesn't exist in …" | `OIDC_HUB_MANAGED_GROUP` or `OIDC_RP_CLIENT_ID` is wrong | Check the names against the Keycloak admin's set-up |
| `UserAdminError`: "already has a sign-in account, but its address isn't verified" | Someone has a sign-in at that address with a password, but never verified it | Ask them to sign in anywhere and verify their address, then invite again |
| `KeycloakError` 409 | An account with that username already exists in your realm but has a different email | Ask the Keycloak admin to look at the account |
| Invited person signs in and is refused | They haven't finished the set-up email, or the role isn't in their token | Check `oidc_common.auth` warnings in your logs; see [Signing users in.md](Signing%20users%20in.md#when-something-goes-wrong) |
| Removed person can still use the app | Their session wasn't ended | Call `end_sessions()` as in step 6 |
| `SSLError` / `CERTIFICATE_VERIFY_FAILED` locally | Zscaler is intercepting TLS | `pip install truststore`, or set `REQUESTS_CA_BUNDLE` to Zscaler's root certificate. Never turn `OIDC_VERIFY_SSL` off |

Every change your app makes shows in Keycloak's admin events for the realm, made by `service-account-my-app-client` or `service-account-my-app-hub`. The Keycloak admin can look these up.

## Reference

`from oidc_common.users import ...`

| Name | What it is |
|---|---|
| `AppUsers.from_settings()` | Builds it from Django settings (step 2) |
| `AppUsers.invite(email, first_name, last_name)` | Returns `InviteResult(user_id, outcome)` |
| `AppUsers.remove(user_id)` | Returns `DELETED`, `REMOVED` or `NOT_MEMBER` |
| `AppUsers.members()` | List of dicts: `id`, `username`, `email`, `firstName`, `lastName` |
| `AppUsers(api, client_id, hub, idp_alias="hub")` | Build it yourself (step 8) |
| `AdminApi(token_url, admin_url, realm, client_id, client_secret, *, verify=True, timeout=15)` | One realm's Admin API, as one client's service account |
| `DirectHub(api, managed_group, setup_actions=..., setup_lifespan=..., email_client_id=None, email_redirect_uri=None)` | The `user-hub` side of an invite |
| `UserAdminError` | Refused; the message is safe to show |
| `KeycloakError` | Keycloak refused or failed: `method`, `path`, `status`, `detail` |

The package's [README](../README.md#inviting-and-removing-users) has the same in brief. Why it works this way, and exactly what the two accounts can and can't do, is in `keycloak-sso/docs/Keycloak-Management/App self-service users.md`.
