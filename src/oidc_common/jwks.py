"""
A realm's signing keys (its JWKS), cached, for checking token signatures.

Shared by the bearer token and logout token verifiers. Keys are refetched:

- when they're older than `ttl` seconds;
- when a token names a key id we don't have, so a Keycloak key rotation works
  without a restart - but at most once every `REFRESH_COOLDOWN` seconds, so
  tokens with made-up key ids can't make us hammer Keycloak. Both endpoints
  that use this are unauthenticated.

Only keys for signatures (`use` absent or `"sig"`) with a key id are kept.
If a refetch fails, the keys already held are used.
"""

import threading
import time

import jwt
import requests


class SigningKeyError(Exception):
    """The keys can't be fetched, or the token's key id isn't one of them."""


class JWKSKeys:
    REFRESH_COOLDOWN = 60

    def __init__(self, jwks_url, *, verify_ssl=True, ttl=3600, timeout=10):
        self.jwks_url = jwks_url
        self.verify_ssl = verify_ssl
        self.ttl = ttl
        self.timeout = timeout
        self._lock = threading.Lock()
        self._keys = {}
        self._fetched_at = 0.0

    def _fetch(self):
        resp = requests.get(self.jwks_url, verify=self.verify_ssl, timeout=self.timeout)
        resp.raise_for_status()
        keys = {}
        for jwk in resp.json().get("keys", []):
            if jwk.get("kid") and jwk.get("use", "sig") == "sig":
                keys[jwk["kid"]] = jwk
        self._keys = keys
        self._fetched_at = time.monotonic()

    def key(self, kid):
        """The public key for key id `kid`."""
        if not kid:
            raise SigningKeyError("token has no key id")
        with self._lock:
            age = time.monotonic() - self._fetched_at
            if (
                not self._keys
                or age > self.ttl
                or (kid not in self._keys and age > self.REFRESH_COOLDOWN)
            ):
                try:
                    self._fetch()
                except (requests.RequestException, ValueError) as exc:
                    if not self._keys:
                        raise SigningKeyError(
                            "could not fetch the issuer's signing keys"
                        ) from exc
            jwk = self._keys.get(kid)
        if jwk is None:
            raise SigningKeyError("token signed with an unknown key")
        try:
            return jwt.PyJWK(jwk).key
        except jwt.PyJWTError as exc:
            raise SigningKeyError("the issuer's signing key can't be used") from exc
