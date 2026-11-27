import jwt
from django.conf import settings
from django.core.exceptions import SuspiciousOperation
from mozilla_django_oidc.auth import OIDCAuthenticationBackend

# The client role a person needs to sign in to the app, unless the app's
# settings say otherwise (OIDC_REQUIRED_ROLE).
DEFAULT_REQUIRED_ROLE = "access"


def required_role():
    """The app's own client role needed to sign in, or None if anyone may."""
    return getattr(settings, "OIDC_REQUIRED_ROLE", DEFAULT_REQUIRED_ROLE)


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
    """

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
