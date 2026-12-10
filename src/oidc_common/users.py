"""
Invite and remove an app's users from its own backend, with no admin signed in.

For an app that has a realm of its own (a one-app realm, such as sso-test),
set up as a "self-service app" in keycloak-sso: see
keycloak-sso/docs/Keycloak-Management/App self-service users.md. The app
acts with service accounts whose rights stop at its own groups:

- in its own realm, its client's service account may create, link, add,
  remove and delete members of `<client>-users`, and nothing about
  `<client>-admins`;
- in the hub, a hub client may find people by email and create and email hub
  accounts in its own group only.

    from oidc_common.users import AdminApi, AppUsers, DirectHub

    realm = AdminApi(token_url=..., admin_url=..., realm="sso-test",
                     client_id="sso-test-app-client", client_secret=...)
    hub = DirectHub(AdminApi(token_url=..., admin_url=..., realm="user-hub",
                             client_id="sso-test-app-hub", client_secret=...),
                    managed_group="sso-test-app-client-managed")
    users = AppUsers(realm, client_id="sso-test-app-client", hub=hub)

    result = users.invite("jo@example.gov.uk", "Jo", "Bloggs")
    users.remove(result.user_id)

Or build one from Django settings with `AppUsers.from_settings()`.

What this never does: delete or change hub accounts it didn't just create in
the same failed invite, or touch anyone in `<client>-admins`. Keycloak
enforces the same limits, so a bug here is refused there too.

What the app must still do itself: check that whoever asks may invite or
remove, log who asked, and keep both client secrets in a secret store. Which
email domains may be invited is also the app's decision.

No Django is needed except by from_settings().
"""

import logging
import time
from dataclasses import dataclass
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)

USER_AGENT = "django-oidc-common"

# Invite outcomes.
INVITED = "invited"  # new sign-in account; set-up email sent
REINVITED = "reinvited"  # sign-in account not yet set up; set-up email sent again
GRANTED = "granted"  # already had a sign-in; access given, no email
ALREADY = "already"  # already had access; nothing changed

# Remove outcomes.
REMOVED = "removed"  # access taken away; account kept, as it's in other groups
DELETED = "deleted"  # access taken away and the account deleted
NOT_MEMBER = "not-member"  # didn't have access; nothing changed

SETUP_ACTIONS = ("VERIFY_EMAIL", "UPDATE_PASSWORD")
SETUP_LIFESPAN = 7 * 24 * 3600


class KeycloakError(Exception):
    """Keycloak refused or failed a request."""

    def __init__(self, method, path, status, detail=""):
        self.method, self.path, self.status, self.detail = method, path, status, detail
        super().__init__(f"{method} {path} -> {status} {detail[:200]}".strip())


class UserAdminError(Exception):
    """A request this module refuses. The message is safe to show the caller."""


def _seg(value):
    return quote(str(value), safe="")


class AdminApi:
    """One realm's Admin API, as one client's service account."""

    def __init__(
        self,
        token_url,
        admin_url,
        realm,
        client_id,
        client_secret,
        *,
        verify=True,
        timeout=15,
        session=None,
    ):
        self.realm = realm
        self.token_endpoint = f"{token_url.rstrip('/')}/realms/{_seg(realm)}/protocol/openid-connect/token"
        self.base = f"{admin_url.rstrip('/')}/admin/realms/{_seg(realm)}"
        self.client_id, self._secret = client_id, client_secret
        self.verify, self.timeout = verify, timeout
        self.session = session or requests.Session()
        self._token, self._token_expires = None, 0.0
        self._group_ids = {}

    # --- plumbing ---------------------------------------------------------

    def _bearer(self):
        # Reused until 30 seconds before it expires: the token endpoint is rate limited.
        if not self._token or time.monotonic() > self._token_expires - 30:
            resp = self.session.post(
                self.token_endpoint,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self._secret,
                },
                headers={"User-Agent": USER_AGENT},
                verify=self.verify,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise KeycloakError("POST", "token", resp.status_code, resp.text)
            body = resp.json()
            self._token = body["access_token"]
            self._token_expires = time.monotonic() + int(body.get("expires_in", 60))
        return self._token

    def request(self, method, path, ok=(200, 201, 204), **kwargs):
        resp = self.session.request(
            method,
            self.base + path,
            headers={
                "Authorization": f"Bearer {self._bearer()}",
                "User-Agent": USER_AGENT,
            },
            verify=self.verify,
            timeout=self.timeout,
            **kwargs,
        )
        if resp.status_code not in ok:
            raise KeycloakError(method, path, resp.status_code, resp.text)
        return resp

    def _json(self, path, **params):
        return self.request("GET", path, params=params).json()

    # --- users and groups -------------------------------------------------

    def get_user(self, user_id):
        return self._json(f"/users/{_seg(user_id)}")

    def find_user_by_email(self, email):
        """The account whose email is exactly this, or None."""
        wanted = email.strip().lower()
        for user in self._json("/users", email=wanted, exact="true"):
            if (user.get("email") or "").lower() == wanted:
                return user
        return None

    def create_user(
        self, username, email, first_name, last_name, groups, email_verified
    ):
        """The new account's id. Created already in `groups` (paths), in one request."""
        resp = self.request(
            "POST",
            "/users",
            json={
                "username": username,
                "email": email,
                "firstName": first_name,
                "lastName": last_name,
                "enabled": True,
                "emailVerified": email_verified,
                "groups": list(groups),
            },
            ok=(201,),
        )
        return resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    def delete_user(self, user_id):
        self.request("DELETE", f"/users/{_seg(user_id)}")

    def has_credentials(self, user_id):
        return bool(self._json(f"/users/{_seg(user_id)}/credentials"))

    def link_identity(self, user_id, alias, idp_user_id, idp_username):
        self.request(
            "POST",
            f"/users/{_seg(user_id)}/federated-identity/{_seg(alias)}",
            json={
                "identityProvider": alias,
                "userId": idp_user_id,
                "userName": idp_username,
            },
        )

    def execute_actions_email(
        self, user_id, actions, lifespan, client_id=None, redirect_uri=None
    ):
        params = {"lifespan": lifespan}
        if client_id and redirect_uri:
            params.update(client_id=client_id, redirect_uri=redirect_uri)
        self.request(
            "PUT",
            f"/users/{_seg(user_id)}/execute-actions-email",
            params=params,
            json=list(actions),
        )

    def group_id(self, name):
        if name not in self._group_ids:
            matches = [
                g
                for g in self._json("/groups", search=name, exact="true")
                if g.get("name") == name
            ]
            if not matches:
                raise UserAdminError(f"Group {name} doesn't exist in {self.realm}.")
            self._group_ids[name] = matches[0]["id"]
        return self._group_ids[name]

    def user_group_names(self, user_id):
        return {g["name"] for g in self._json(f"/users/{_seg(user_id)}/groups")}

    def add_to_group(self, user_id, group_name):
        self.request(
            "PUT", f"/users/{_seg(user_id)}/groups/{_seg(self.group_id(group_name))}"
        )

    def remove_from_group(self, user_id, group_name):
        self.request(
            "DELETE", f"/users/{_seg(user_id)}/groups/{_seg(self.group_id(group_name))}"
        )

    def group_members(self, group_name, page=100):
        gid, first = _seg(self.group_id(group_name)), 0
        while True:
            batch = self._json(
                f"/groups/{gid}/members",
                first=first,
                max=page,
                briefRepresentation="true",
            )
            yield from batch
            if len(batch) < page:
                return
            first += page


@dataclass(frozen=True)
class HubAccount:
    id: str
    username: str
    first_name: str
    last_name: str
    new: bool  # created by this invite


class DirectHub:
    """
    The hub side of an invite, done with the app's own hub client.

    The hub client needs `view-users` (to find people by email) and Admin
    Permissions view, view-members, manage-members and manage-membership on
    `managed_group` only. Every hub account it creates goes in that group.
    """

    def __init__(
        self,
        api,
        managed_group,
        setup_actions=SETUP_ACTIONS,
        setup_lifespan=SETUP_LIFESPAN,
        email_client_id=None,
        email_redirect_uri=None,
    ):
        self.api = api
        self.managed_group = managed_group.strip("/")
        self.setup_actions = tuple(setup_actions)
        self.setup_lifespan = setup_lifespan
        # A hub client and one of its redirect URIs: the set-up email then
        # ends with "Back to application". Without them it ends on the hub's page.
        self.email_client_id, self.email_redirect_uri = (
            email_client_id,
            email_redirect_uri,
        )

    def prepare(self, email, first_name, last_name):
        """The person's hub account, found or created. Refuses one we can't be sure is theirs."""
        user = self.api.find_user_by_email(email)
        if user is None:
            hub_id = self.api.create_user(
                email,
                email,
                first_name,
                last_name,
                groups=[f"/{self.managed_group}"],
                email_verified=False,
            )
            user = self.api.get_user(hub_id)
            return HubAccount(
                user["id"], user["username"], first_name, last_name, new=True
            )
        # Only link to an account whose address is verified, or that can't sign
        # in yet, so only whoever reads the inbox can make it usable (security
        # review M5). An unverified account with a password may be someone who
        # changed their address to this one.
        if not user.get("emailVerified") and self.api.has_credentials(user["id"]):
            logger.warning(
                "invite of %s refused: hub account %s has credentials and an unverified address",
                email,
                user["id"],
            )
            raise UserAdminError(
                f"{email} already has a sign-in account, but its address isn't verified, so we can't be sure "
                "it's theirs. Ask them to sign in and verify their address, then invite them again."
            )
        return HubAccount(
            user["id"],
            user["username"],
            user.get("firstName") or first_name,
            user.get("lastName") or last_name,
            new=False,
        )

    def finish(self, account):
        """Send the set-up email if the account can't sign in yet. Returns the outcome."""
        if not account.new:
            user = self.api.get_user(account.id)
            if user.get("emailVerified") or self.api.has_credentials(account.id):
                return GRANTED
        self.api.execute_actions_email(
            account.id,
            self.setup_actions,
            self.setup_lifespan,
            client_id=self.email_client_id,
            redirect_uri=self.email_redirect_uri,
        )
        return INVITED if account.new else REINVITED

    def undo(self, account):
        """Delete a hub account only if this invite created it."""
        if account.new:
            self.api.delete_user(account.id)


@dataclass(frozen=True)
class InviteResult:
    user_id: str
    outcome: str


class AppUsers:
    """Invite and remove the users of one app, in the app's own realm."""

    def __init__(self, api, client_id, hub, idp_alias="hub"):
        self.api, self.hub, self.idp_alias = api, hub, idp_alias
        self.users_group = f"{client_id}-users"
        self.admins_group = f"{client_id}-admins"

    @classmethod
    def from_settings(cls):
        """
        Built from Django settings: KEYCLOAK_BASE_URL, KEYCLOAK_ADMIN_URL,
        KEYCLOAK_REALM, OIDC_RP_CLIENT_ID, OIDC_RP_CLIENT_SECRET,
        OIDC_HUB_CLIENT_ID, OIDC_HUB_CLIENT_SECRET, OIDC_HUB_MANAGED_GROUP, and
        optionally KEYCLOAK_HUB_REALM ("user-hub"), KEYCLOAK_HUB_IDP_ALIAS
        ("hub") and OIDC_VERIFY_SSL.
        """
        from django.conf import settings

        common = {
            "token_url": settings.KEYCLOAK_BASE_URL,
            "admin_url": settings.KEYCLOAK_ADMIN_URL,
            "verify": getattr(settings, "OIDC_VERIFY_SSL", True),
        }
        realm = AdminApi(
            realm=settings.KEYCLOAK_REALM,
            client_id=settings.OIDC_RP_CLIENT_ID,
            client_secret=settings.OIDC_RP_CLIENT_SECRET,
            **common,
        )
        hub = DirectHub(
            AdminApi(
                realm=getattr(settings, "KEYCLOAK_HUB_REALM", "user-hub"),
                client_id=settings.OIDC_HUB_CLIENT_ID,
                client_secret=settings.OIDC_HUB_CLIENT_SECRET,
                **common,
            ),
            managed_group=settings.OIDC_HUB_MANAGED_GROUP,
        )
        return cls(
            realm,
            settings.OIDC_RP_CLIENT_ID,
            hub,
            idp_alias=getattr(settings, "KEYCLOAK_HUB_IDP_ALIAS", "hub"),
        )

    def invite(self, email, first_name, last_name):
        """
        Give a person access, setting up their sign-in if they have none.
        Returns an InviteResult; raises UserAdminError or KeycloakError, with
        anything this call created undone.
        """
        email = (email or "").strip().lower()
        if "@" not in email or any(c.isspace() for c in email):
            raise UserAdminError("Enter a valid email address.")
        if not (first_name or "").strip() or not (last_name or "").strip():
            raise UserAdminError("Enter their first and last name.")

        existing = self.api.find_user_by_email(email)
        if existing:
            if self.users_group in self.api.user_group_names(existing["id"]):
                return InviteResult(existing["id"], ALREADY)
            # Made by an earlier sign-in through the hub, so already linked.
            self.api.add_to_group(existing["id"], self.users_group)
            logger.info("invite: %s (%s) given access", email, existing["id"])
            return InviteResult(existing["id"], GRANTED)

        account = self.hub.prepare(email, first_name.strip(), last_name.strip())
        user_id = None
        try:
            user_id = self.api.create_user(
                account.username,
                email,
                account.first_name,
                account.last_name,
                groups=[f"/{self.users_group}"],
                email_verified=True,
            )
            self.api.link_identity(
                user_id, self.idp_alias, account.id, account.username
            )
            outcome = self.hub.finish(account)
        except Exception:
            if user_id:
                self._quietly(self.api.delete_user, user_id)
            self._quietly(self.hub.undo, account)
            raise
        logger.info("invite: %s (%s) %s", email, user_id, outcome)
        return InviteResult(user_id, outcome)

    def remove(self, user_id):
        """
        Take a person's access away, and delete their account in this realm if
        nothing else in it uses it. Their hub sign-in is never touched. Admins
        are refused: an admin removes another admin on the portal.
        """
        groups = self.api.user_group_names(user_id)
        if self.admins_group in groups:
            raise UserAdminError(
                "That person is an admin of this app, so they can't be removed here."
            )
        if self.users_group not in groups:
            return NOT_MEMBER
        if groups == {self.users_group}:
            self.api.delete_user(user_id)
            logger.info("remove: %s deleted", user_id)
            return DELETED
        self.api.remove_from_group(user_id, self.users_group)
        logger.info(
            "remove: %s removed; kept for %s",
            user_id,
            sorted(groups - {self.users_group}),
        )
        return REMOVED

    def members(self):
        """The people with access: id, username, email, firstName, lastName."""
        return list(self.api.group_members(self.users_group))

    @staticmethod
    def _quietly(fn, arg):
        try:
            fn(arg)
        except Exception:
            logger.exception(
                "invite roll-back: %s(%s) failed", getattr(fn, "__name__", fn), arg
            )
