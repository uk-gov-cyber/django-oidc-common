"""Who someone is: their Keycloak sub, never their email (security review M8)."""

from io import StringIO
from unittest import mock

import jwt
import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import SuspiciousOperation
from django.core.management import call_command
from django.test import RequestFactory

from oidc_common.auth import KeycloakOIDCBackend, legacy_username
from oidc_common.checks import legacy_linking

pytestmark = pytest.mark.django_db

User = get_user_model()
ACCESS = jwt.encode(
    {"resource_access": {"test-client": {"roles": ["access"]}}},
    "k" * 32,
    algorithm="HS256",
)


def userinfo(sub="sub-alice", email="alice@example.gov.uk", **extra):
    return {
        "sub": sub,
        "email": email,
        "email_verified": True,
        "given_name": "Alice",
        "family_name": "Smith",
        **extra,
    }


def sign_in(info, id_token_sub=None):
    from django.contrib.sessions.backends.db import SessionStore

    backend = KeycloakOIDCBackend()
    backend.request = RequestFactory().get("/")
    backend.request.session = SessionStore()
    payload = {"sub": id_token_sub or info.get("sub"), "sid": "s1"}
    with mock.patch(
        "mozilla_django_oidc.auth.OIDCAuthenticationBackend.get_userinfo",
        return_value=info,
    ):
        return backend.get_or_create_user(ACCESS, "id-token", payload)


def test_new_person_gets_a_user_named_by_sub():
    user = sign_in(userinfo())
    assert (user.username, user.email, user.first_name, user.last_name) == (
        "sub-alice",
        "alice@example.gov.uk",
        "Alice",
        "Smith",
    )


def test_same_sub_is_the_same_user_whatever_the_email():
    first = sign_in(userinfo())
    again = sign_in(userinfo(email="alice.smith@example.gov.uk"))
    assert again.pk == first.pk
    assert again.email == "alice.smith@example.gov.uk"


def test_new_holder_of_an_old_address_gets_their_own_user():
    # Alice's account is gone; someone else is given alice@ and signs in.
    alice = sign_in(userinfo())
    alice.is_staff = True
    alice.save()

    newcomer = sign_in(userinfo(sub="sub-newcomer"))

    assert newcomer.pk != alice.pk
    assert not newcomer.is_staff


def test_someone_who_changes_their_address_to_anothers_stays_themselves():
    alice = sign_in(userinfo())
    eve = sign_in(userinfo(sub="sub-eve", email="eve@example.gov.uk"))
    assert sign_in(userinfo(sub="sub-eve", email="alice@example.gov.uk")).pk == eve.pk
    assert User.objects.get(pk=alice.pk).username == "sub-alice"


def test_local_users_with_the_same_email_are_never_picked():
    admin = User.objects.create_superuser("admin", "alice@example.gov.uk", "pw")
    assert sign_in(userinfo()).pk != admin.pk


@pytest.mark.parametrize(
    "info",
    [
        userinfo(email_verified=False),
        {k: v for k, v in userinfo().items() if k != "email_verified"},
        userinfo(sub=""),
    ],
)
def test_refused(info):
    with pytest.raises(SuspiciousOperation):
        sign_in(info)
    assert not User.objects.exists()


def test_userinfo_for_someone_else_is_refused():
    with pytest.raises(SuspiciousOperation, match="sub"):
        sign_in(userinfo(), id_token_sub="sub-someone-else")


def test_username_setting_cannot_bring_back_email_names(settings):
    settings.OIDC_USERNAME_ALGO = "oidc_common.auth.legacy_username"
    assert sign_in(userinfo()).username == "sub-alice"


# Moving from 0.2


def legacy_user(email="alice@example.gov.uk", **extra):
    return User.objects.create_user(legacy_username(email), email=email, **extra)


def test_legacy_user_not_linked_by_default():
    old = legacy_user(is_staff=True)
    assert sign_in(userinfo()).pk != old.pk


def test_legacy_user_linked_while_turned_on(settings):
    settings.OIDC_LINK_LEGACY_USERS = True
    old = legacy_user(is_staff=True)

    user = sign_in(userinfo())

    assert user.pk == old.pk and user.is_staff
    assert user.username == "sub-alice"
    # Linked once: a later sign-in with the address by someone else gets a new user.
    assert sign_in(userinfo(sub="sub-newcomer")).pk != old.pk


def test_only_users_named_by_the_old_hash_are_linked(settings):
    settings.OIDC_LINK_LEGACY_USERS = True
    local = User.objects.create_user("alice", email="alice@example.gov.uk")
    assert sign_in(userinfo()).pk != local.pk


def test_legacy_linking_warns_while_on(settings):
    assert legacy_linking(None) == []
    settings.OIDC_LINK_LEGACY_USERS = True
    assert [w.id for w in legacy_linking(None)] == ["oidc_common.W003"]


def test_legacy_users_command_lists_and_deactivates():
    old = legacy_user()
    sign_in(userinfo(sub="sub-bob", email="bob@example.gov.uk"))
    out = StringIO()

    call_command("oidc_legacy_users", stdout=out)
    assert f"{old.pk}\talice@example.gov.uk" in out.getvalue()
    assert "Found 1 users" in out.getvalue()

    call_command("oidc_legacy_users", "--deactivate", stdout=StringIO())
    old.refresh_from_db()
    assert not old.is_active
    assert User.objects.get(username="sub-bob").is_active
