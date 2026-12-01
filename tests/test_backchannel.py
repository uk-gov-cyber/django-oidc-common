import time
from datetime import timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.sessions.backends.db import SessionStore
from django.core.management import call_command
from django.utils import timezone

from oidc_common import backchannel
from oidc_common.backchannel import (
    InvalidLogoutToken,
    LogoutTokenVerifier,
    purge_stale_sessions,
    verify_logout_token,
)
from oidc_common.jwks import JWKSKeys
from oidc_common.models import OIDCSession

from .conftest import KID, public_jwk


def test_valid_token(make_logout_token):
    payload = verify_logout_token(make_logout_token())
    assert payload["sid"] == "kc-session-1"
    assert payload["sub"] == "user-1"


def test_sub_only_is_accepted(make_logout_token):
    assert verify_logout_token(make_logout_token(sid=None))["sub"] == "user-1"


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({"iss": "https://evil.example/realms/TEST"}, "issuer"),
        ({"aud": "some-other-client"}, "audience"),
        ({"events": {}}, "backchannel-logout event"),
        ({"nonce": "abc"}, "nonce"),
        ({"sid": None, "sub": None}, "sub and/or sid"),
        ({"kid": "unknown-key"}, "unknown key"),
    ],
)
def test_rejected_tokens(make_logout_token, overrides, reason):
    with pytest.raises(InvalidLogoutToken, match=f"(?i){reason.split()[0]}"):
        verify_logout_token(make_logout_token(**overrides))


def test_wrong_signing_key_is_rejected(make_logout_token):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(InvalidLogoutToken):
        verify_logout_token(make_logout_token(key=other_key))


# Security review M7


def test_key_rotation_refetches_the_keys(make_logout_token, jwks, rsa_key):
    verify_logout_token(make_logout_token())
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwks.return_value.json.return_value = {
        "keys": [public_jwk(rsa_key), public_jwk(new, kid="rotated")]
    }
    backchannel._settings_verifier().keys._fetched_at -= JWKSKeys.REFRESH_COOLDOWN + 1

    assert (
        verify_logout_token(make_logout_token(kid="rotated", key=new))["sub"]
        == "user-1"
    )
    assert jwks.call_count == 2


def test_keys_are_cached(make_logout_token, jwks):
    for _ in range(3):
        verify_logout_token(make_logout_token())
    assert jwks.call_count == 1


def test_made_up_key_ids_dont_refetch_every_time(make_logout_token, jwks):
    verify_logout_token(make_logout_token())
    for _ in range(3):
        with pytest.raises(InvalidLogoutToken, match="unknown key"):
            verify_logout_token(make_logout_token(kid="made-up"))
    assert jwks.call_count == 1


def test_keys_are_refetched_after_their_ttl(make_logout_token, jwks):
    verify_logout_token(make_logout_token())
    backchannel._settings_verifier().keys._fetched_at -= 3601
    verify_logout_token(make_logout_token())
    assert jwks.call_count == 2


def test_encryption_keys_are_ignored(make_logout_token, jwks, rsa_key):
    jwks.return_value.json.return_value = {"keys": [public_jwk(rsa_key, use="enc")]}
    with pytest.raises(InvalidLogoutToken, match="unknown key"):
        verify_logout_token(make_logout_token())


def test_keycloak_unreachable_is_a_400_not_a_500(make_logout_token, jwks):
    import requests

    jwks.side_effect = requests.ConnectionError("down")
    with pytest.raises(InvalidLogoutToken, match="could not fetch"):
        verify_logout_token(make_logout_token())


def test_missing_kid_is_rejected_not_a_crash(make_logout_token):
    with pytest.raises(InvalidLogoutToken, match="key id"):
        verify_logout_token(make_logout_token(kid=None))


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({"iat": None}, "iat"),
        ({"iat": int(time.time()) - 3600}, "too old"),
        ({"exp": int(time.time()) - 3600}, "expired"),
        ({"typ": "ID"}, "not a logout token"),
        ({"typ": "Bearer"}, "not a logout token"),
        ({"headers": {"typ": "at+jwt"}}, "not a logout token"),
    ],
)
def test_m7_rejected_tokens(make_logout_token, overrides, reason):
    with pytest.raises(InvalidLogoutToken, match=reason):
        verify_logout_token(make_logout_token(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"typ": "Logout"},
        {"headers": {"typ": "logout+jwt"}},
        {"headers": {"typ": "JWT"}},
        {"exp": int(time.time()) + 120},
    ],
)
def test_keycloak_and_spec_logout_tokens_accepted(make_logout_token, overrides):
    assert verify_logout_token(make_logout_token(**overrides))["sid"] == "kc-session-1"


def test_unsigned_or_hmac_tokens_rejected(make_logout_token):
    claims = jwt.decode(make_logout_token(), options={"verify_signature": False})
    for token in (
        jwt.encode(claims, None, algorithm="none", headers={"kid": KID}),
        jwt.encode(claims, "s" * 32, algorithm="HS256", headers={"kid": KID}),
    ):
        with pytest.raises(InvalidLogoutToken, match="algorithm"):
            verify_logout_token(token)


def test_verifier_for_another_realm():
    verifier = LogoutTokenVerifier("https://kc.example/realms/GCU/", "gcu-client")
    assert verifier.issuer == "https://kc.example/realms/GCU"
    assert (
        verifier.keys.jwks_url
        == "https://kc.example/realms/GCU/protocol/openid-connect/certs"
    )
    with pytest.raises(ValueError):
        LogoutTokenVerifier("https://kc.example/realms/GCU", "")


def _session():
    store = SessionStore()
    store.create()
    return store.session_key


def _row(session_key, minutes_old):
    row = OIDCSession.objects.create(
        sid=session_key, sub="user-1", session_key=session_key
    )
    OIDCSession.objects.filter(pk=row.pk).update(
        created_at=timezone.now() - timedelta(minutes=minutes_old)
    )


@pytest.mark.django_db
def test_purge_removes_ended_and_old_rows(settings):
    settings.OIDC_SESSION_MAX_AGE = 3600
    live = _session()
    _row(live, minutes_old=10)  # kept: its session is live
    _row(_session(), minutes_old=61)  # removed: too old
    _row("ended-session", minutes_old=10)  # removed: its session has ended
    _row("signing-in-now", minutes_old=0)  # kept: its session isn't saved yet

    assert purge_stale_sessions() == 2
    assert set(OIDCSession.objects.values_list("session_key", flat=True)) == {
        live,
        "signing-in-now",
    }


@pytest.mark.django_db
def test_purge_without_database_sessions_only_removes_old_rows(settings):
    settings.SESSION_ENGINE = "django.contrib.sessions.backends.cache"
    _row("ended-session", minutes_old=10)
    _row("very-old", minutes_old=24 * 60)
    assert purge_stale_sessions() == 1
    assert OIDCSession.objects.get().session_key == "ended-session"


@pytest.mark.django_db
def test_purge_command(capsys):
    _row("ended-session", minutes_old=10)
    call_command("purge_oidc_sessions")
    assert "Deleted 1 OIDCSession rows." in capsys.readouterr().out
    assert not OIDCSession.objects.exists()


@pytest.mark.django_db
def test_sign_in_purges_and_keeps_its_own_row(rf, monkeypatch):
    from oidc_common.signals import record_oidc_session

    monkeypatch.setattr(backchannel, "_last_purge", 0.0)
    _row("ended-session", minutes_old=10)
    request = rf.get("/")
    request.session = SessionStore()
    request.session.update({"oidc_sid": "kc-1", "oidc_sub": "user-1"})
    request.session.create()  # its key exists, but a real sign-in saves it later

    record_oidc_session(None, request, None)
    record_oidc_session(None, request, None)  # within the hour: no second purge

    assert list(OIDCSession.objects.values_list("session_key", flat=True)) == [
        request.session.session_key
    ]
