"""
Checking Keycloak's back-channel logout tokens (OpenID Connect Back-Channel
Logout 1.0), and tidying up the OIDCSession rows they're matched against.

LogoutTokenVerifier reads no settings, so an app serving several realms can
keep one per realm. verify_logout_token() uses one built from the app's
settings (REALM_URL, OIDC_RP_CLIENT_ID, OIDC_OP_JWKS_ENDPOINT, ...).
"""

import threading
import time
from datetime import timedelta

import jwt
from django.conf import settings
from django.contrib.sessions.models import Session
from django.utils import timezone

from .jwks import JWKSKeys, SigningKeyError

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
# Header typ values accepted: the spec's, and the generic one. Absent is fine.
_HEADER_TYPES = {"logout+jwt", "jwt"}
# Keycloak's own typ claim for logout tokens. Any other (ID, Bearer, Refresh)
# means some other kind of token, signed with the same key, has been sent.
_KEYCLOAK_TYP = "logout"


class InvalidLogoutToken(Exception):
    pass


class LogoutTokenVerifier:
    """
    Verifies logout tokens from one issuer, for one client (the audience):

    - signed by one of the issuer's keys (JWKSKeys: cached, refetched on key
      rotation, rate-limited);
    - `iss` exactly the issuer, `aud` contains the client, `iat` present and
      no older than `max_age` seconds, `exp` valid if present;
    - a token of the right kind: the backchannel-logout event, no `nonce`, a
      `sub` and/or `sid`, and no other kind's `typ`.
    """

    def __init__(
        self,
        issuer,
        audience,
        *,
        jwks_url=None,
        algorithms=("RS256",),
        verify_ssl=True,
        leeway=60,
        max_age=300,
        jwks_ttl=3600,
        timeout=10,
    ):
        if not issuer or not audience:
            raise ValueError("issuer and audience are both required")
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.algorithms = list(algorithms)
        self.leeway = leeway
        self.max_age = max_age
        self.keys = JWKSKeys(
            jwks_url or f"{self.issuer}/protocol/openid-connect/certs",
            verify_ssl=verify_ssl,
            ttl=jwks_ttl,
            timeout=timeout,
        )

    def verify(self, token):
        """The token's claims, if it's a valid logout token; else InvalidLogoutToken."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidLogoutToken("malformed logout_token") from exc
        if header.get("alg") not in self.algorithms:
            raise InvalidLogoutToken("logout_token signed with an unexpected algorithm")
        typ = header.get("typ")
        if typ is not None and str(typ).lower() not in _HEADER_TYPES:
            raise InvalidLogoutToken("not a logout token")
        try:
            key = self.keys.key(header.get("kid"))
        except SigningKeyError as exc:
            raise InvalidLogoutToken(str(exc)) from exc
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=self.algorithms,
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["iat", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidLogoutToken(str(exc)) from exc

        # Keycloak's logout tokens may have no exp, so a stale one is refused by its age instead.
        if claims["iat"] < time.time() - self.max_age - self.leeway:
            raise InvalidLogoutToken("logout_token is too old")
        if "typ" in claims and str(claims["typ"]).lower() != _KEYCLOAK_TYP:
            raise InvalidLogoutToken("not a logout token")
        if BACKCHANNEL_LOGOUT_EVENT not in (claims.get("events") or {}):
            raise InvalidLogoutToken("missing backchannel-logout event claim")
        if "nonce" in claims:
            raise InvalidLogoutToken("logout_token must not contain a nonce")
        if not claims.get("sid") and not claims.get("sub"):
            raise InvalidLogoutToken("logout_token must contain sub and/or sid")
        return claims


_verifiers = {}
_verifiers_lock = threading.Lock()


def _settings_verifier():
    """The app's verifier, built once per set of settings, so its key cache lasts."""
    config = (
        settings.REALM_URL,
        settings.OIDC_RP_CLIENT_ID,
        settings.OIDC_OP_JWKS_ENDPOINT,
        settings.OIDC_RP_SIGN_ALGO,
        settings.OIDC_VERIFY_SSL,
    )
    with _verifiers_lock:
        verifier = _verifiers.get(config)
        if verifier is None:
            issuer, audience, jwks_url, algorithm, verify_ssl = config
            verifier = _verifiers[config] = LogoutTokenVerifier(
                issuer,
                audience,
                jwks_url=jwks_url,
                algorithms=(algorithm,),
                verify_ssl=verify_ssl,
            )
    return verifier


def verify_logout_token(token):
    """Verifies a back-channel logout_token against the app's own realm and client (see LogoutTokenVerifier)."""
    return _settings_verifier().verify(token)


# Tidying up OIDCSession rows

PURGE_INTERVAL = 3600
_DB_SESSION_ENGINES = {
    "django.contrib.sessions.backends.db",
    "django.contrib.sessions.backends.cached_db",
}
_last_purge = 0.0


def purge_stale_sessions():
    """
    Deletes OIDCSession rows that can't matter any more: older than
    OIDC_SESSION_MAX_AGE seconds (default 36000, Keycloak's default SSO
    session max lifespan of 10 hours, after which Keycloak sends no logout),
    or whose Django session has ended (once the row is 5 minutes old).
    Returns how many.
    """
    from .models import OIDCSession

    max_age = getattr(settings, "OIDC_SESSION_MAX_AGE", 36000)
    old, _ = OIDCSession.objects.filter(
        created_at__lt=timezone.now() - timedelta(seconds=max_age)
    ).delete()
    if settings.SESSION_ENGINE not in _DB_SESSION_ENGINES:
        return old  # The sessions aren't in the database, so we can't tell which have ended.
    live = Session.objects.filter(expire_date__gt=timezone.now()).values("session_key")
    # A sign-in's session is saved only as its response goes out, so recent rows are left alone.
    settled = OIDCSession.objects.filter(
        created_at__lt=timezone.now() - timedelta(minutes=5)
    )
    ended, _ = settled.exclude(session_key__in=live).delete()
    return old + ended


def purge_stale_sessions_now_and_then():
    """purge_stale_sessions(), at most once every PURGE_INTERVAL seconds in each process."""
    global _last_purge
    now = time.monotonic()
    if _last_purge and now - _last_purge < PURGE_INTERVAL:
        return 0
    _last_purge = now
    return purge_stale_sessions()
