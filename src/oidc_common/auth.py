import logging

import jwt
from django.conf import settings
from django.core.exceptions import SuspiciousOperation
from mozilla_django_oidc.auth import OIDCAuthenticationBackend, default_username_algo

logger = logging.getLogger(__name__)

# The client role a person needs to sign in to the app, unless the app's
# settings say otherwise (OIDC_REQUIRED_ROLE).
DEFAULT_REQUIRED_ROLE = "access"


def required_role():
    """The app's own client role needed to sign in, or None if anyone may."""
    return getattr(settings, "OIDC_REQUIRED_ROLE", DEFAULT_REQUIRED_ROLE)


def link_legacy_users():
    """Whether a sign-in may take over a user made by version 0.2 or earlier (OIDC_LINK_LEGACY_USERS)."""
    return getattr(settings, "OIDC_LINK_LEGACY_USERS", False) is True


def legacy_username(email):
    """The username mozilla-django-oidc's default gave a user made for `email`, as versions up to 0.2 did."""
    return default_username_algo(email)


def client_roles(access_token, client_id):
    """
    The roles the access token gives the person on client_id.

    Not signature-checked: mozilla-django-oidc has just fetched this token
    from the token endpoint itself, over TLS, with the app's own secret, so
    it can only have come from Keycloak (OIDC Core 3.1.3.7). Never use this
    on a token that arrived any other way, such as in a request header.
    """
    try:
        claims = jwt.decode(access_token or "", options={"verify_signature": False})
    except jwt.PyJWTError:
        return set()
    return set(
        (claims.get("resource_access") or {}).get(client_id, {}).get("roles") or []
    )


class KeycloakOIDCBackend(OIDCAuthenticationBackend):
    """
    Refuses sign-in to anyone without the app's required client role (required_role),
    then stashes the Keycloak session id (sid) and subject (sub) claims from the ID token
    onto the request session before the user is logged in, so the user_logged_in signal receiver
    (signals.py) can record which local Django session belongs to which Keycloak SSO session.
    That mapping is what lets a later back-channel logout notification find and end it.

    Who someone is here is their Keycloak account's `sub`, kept as the Django
    username - never their email address, which can change or pass to someone
    else (security review M8). Sign-in also needs a verified email. Email and
    names are copied onto the user at each sign-in, for display only.
    """

    def get_userinfo(self, access_token, id_token, payload):
        user_info = super().get_userinfo(access_token, id_token, payload)
        # OIDC Core 5.3.2: userinfo must be about the person the ID token is for.
        if not user_info.get("sub") or user_info.get("sub") != payload.get("sub"):
            raise SuspiciousOperation("userinfo sub doesn't match the ID token's")
        return user_info

    def verify_claims(self, claims):
        if not claims.get("sub"):
            logger.warning("sign-in refused: no sub")
            return False
        if claims.get("email") and claims.get("email_verified") is not True:
            logger.warning(
                "sign-in refused: sub %s has an unverified email address", claims["sub"]
            )
            return False
        return super().verify_claims(claims)

    def filter_users_by_claims(self, claims):
        """The user whose username is the claims' sub; with OIDC_LINK_LEGACY_USERS, a pre-0.3 user is linked first."""
        sub = claims.get("sub")
        if not sub:
            return self.UserModel.objects.none()
        users = self.UserModel.objects.filter(**{self.UserModel.USERNAME_FIELD: sub})
        if not users.exists() and link_legacy_users():
            self._link_legacy_user(claims)
        return users.all()

    def _link_legacy_user(self, claims):
        """
        Up to version 0.2, users were matched by email and named with a hash of
        it. Give the one made for this verified email the person's sub, so they
        keep their user. Only while OIDC_LINK_LEGACY_USERS is on: once everyone
        has signed in, turn it off, or a new holder of an old address could
        take over an old user.
        """
        email = claims.get("email")
        if not email:
            return
        legacy = self.UserModel.objects.filter(
            **{self.UserModel.USERNAME_FIELD: legacy_username(email)},
            email__iexact=email,
        )
        if legacy.count() == 1:
            user = legacy.get()
            setattr(user, self.UserModel.USERNAME_FIELD, claims["sub"])
            user.save(update_fields=[self.UserModel.USERNAME_FIELD])
            logger.info(
                "linked pre-0.3 user %s (%s) to sub %s", user.pk, email, claims["sub"]
            )

    def get_username(self, claims):
        # Always the sub: OIDC_USERNAME_ALGO is ignored, so a setting can't bring back email matching.
        return claims["sub"]

    def create_user(self, claims):
        user = super().create_user(claims)
        return self.update_user(user, claims)

    def update_user(self, user, claims):
        """Copies email and names from Keycloak, for display. They don't decide who the user is."""
        values = {
            "email": claims.get("email", ""),
            "first_name": claims.get("given_name", ""),
            "last_name": claims.get("family_name", ""),
        }
        changed = [
            field
            for field, value in values.items()
            if hasattr(user, field)
            and value is not None
            and getattr(user, field) != value
        ]
        for field in changed:
            setattr(user, field, values[field])
        if changed:
            user.save(update_fields=changed)
        return user

    def get_or_create_user(self, access_token, id_token, payload):
        role = required_role()
        if role and role not in client_roles(access_token, self.OIDC_RP_CLIENT_ID):
            # mozilla-django-oidc turns this into a failed sign-in and logs it.
            raise SuspiciousOperation(
                f"sub {payload.get('sub')} lacks client role {role!r} on {self.OIDC_RP_CLIENT_ID}"
            )
        self.request.session["oidc_sid"] = payload.get("sid")
        self.request.session["oidc_sub"] = payload.get("sub")
        return super().get_or_create_user(access_token, id_token, payload)
