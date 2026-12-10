import itertools
from unittest import mock

import pytest

from oidc_common import users
from oidc_common.users import (
    ALREADY,
    DELETED,
    GRANTED,
    INVITED,
    NOT_MEMBER,
    REINVITED,
    REMOVED,
    AdminApi,
    AppUsers,
    DirectHub,
    KeycloakError,
    UserAdminError,
)

CLIENT = "my-app"
USERS, ADMINS = f"{CLIENT}-users", f"{CLIENT}-admins"
HUB_GROUP = f"{CLIENT}-managed"

_ids = itertools.count(1)


class FakeRealm:
    """The AdminApi methods AppUsers and DirectHub use, in memory."""

    def __init__(self, name):
        self.realm = name
        self.users = {}  # id -> dict
        self.groups = {}  # id -> set of group names
        self.links = {}  # id -> (alias, idp id, idp username)
        self.credentials = set()
        self.emails = []
        self.fail = {}  # method name -> exception

    def _maybe_fail(self, name):
        if name in self.fail:
            raise self.fail[name]

    def add(self, email, groups=(), verified=True, username=None, credentials=False):
        uid = f"{self.realm}-{next(_ids)}"
        self.users[uid] = {
            "id": uid,
            "username": username or email,
            "email": email,
            "emailVerified": verified,
            "firstName": "F",
            "lastName": "L",
        }
        self.groups[uid] = set(groups)
        if credentials:
            self.credentials.add(uid)
        return uid

    def get_user(self, user_id):
        return dict(self.users[user_id])

    def find_user_by_email(self, email):
        return next((dict(u) for u in self.users.values() if u["email"] == email), None)

    def create_user(
        self, username, email, first_name, last_name, groups, email_verified
    ):
        self._maybe_fail("create_user")
        uid = self.add(email, [g.strip("/") for g in groups], email_verified, username)
        self.users[uid].update(firstName=first_name, lastName=last_name)
        return uid

    def delete_user(self, user_id):
        self._maybe_fail("delete_user")
        self.users.pop(user_id)
        self.groups.pop(user_id)
        self.links.pop(user_id, None)

    def has_credentials(self, user_id):
        return user_id in self.credentials

    def link_identity(self, user_id, alias, idp_user_id, idp_username):
        self._maybe_fail("link_identity")
        self.links[user_id] = (alias, idp_user_id, idp_username)

    def execute_actions_email(
        self, user_id, actions, lifespan, client_id=None, redirect_uri=None
    ):
        self._maybe_fail("execute_actions_email")
        self.emails.append((user_id, tuple(actions)))

    def user_group_names(self, user_id):
        return set(self.groups[user_id])

    def add_to_group(self, user_id, group_name):
        self.groups[user_id].add(group_name)

    def remove_from_group(self, user_id, group_name):
        self.groups[user_id].discard(group_name)

    def group_members(self, group_name):
        return [self.get_user(u) for u, g in self.groups.items() if group_name in g]


@pytest.fixture
def realm():
    return FakeRealm("app")


@pytest.fixture
def hub_realm():
    return FakeRealm("hub")


@pytest.fixture
def app(realm, hub_realm):
    return AppUsers(realm, CLIENT, DirectHub(hub_realm, managed_group=HUB_GROUP))


# --- invite -------------------------------------------------------------------


def test_invite_someone_new_makes_both_accounts_links_them_and_emails(
    app, realm, hub_realm
):
    result = app.invite(" Jo@Example.gov.uk ", "Jo", "Bloggs")

    assert result.outcome == INVITED
    (hub_id,) = hub_realm.users
    assert hub_realm.groups[hub_id] == {HUB_GROUP}
    assert hub_realm.users[hub_id]["emailVerified"] is False
    assert hub_realm.emails == [(hub_id, ("VERIFY_EMAIL", "UPDATE_PASSWORD"))]
    user = realm.users[result.user_id]
    assert user["email"] == "jo@example.gov.uk" and user["emailVerified"] is True
    assert realm.groups[result.user_id] == {USERS}
    assert realm.links[result.user_id] == ("hub", hub_id, "jo@example.gov.uk")


def test_invite_someone_with_a_verified_sign_in_links_it_without_email(
    app, realm, hub_realm
):
    hub_id = hub_realm.add(
        "jo@example.gov.uk", groups=["portal-managed"], username="jo", credentials=True
    )

    result = app.invite("jo@example.gov.uk", "Jo", "Bloggs")

    assert result.outcome == GRANTED
    assert hub_realm.emails == []
    assert hub_realm.groups[hub_id] == {"portal-managed"}  # hub account untouched
    assert (
        realm.users[result.user_id]["username"] == "jo"
    )  # the hub's username, as first sign-in would use
    assert realm.links[result.user_id] == ("hub", hub_id, "jo")


def test_invite_someone_whose_sign_in_was_never_set_up_emails_again(app, hub_realm):
    hub_realm.add("jo@example.gov.uk", verified=False)

    assert app.invite("jo@example.gov.uk", "Jo", "Bloggs").outcome == REINVITED
    assert len(hub_realm.emails) == 1


def test_invite_refuses_an_unverified_sign_in_that_has_a_password(
    app, realm, hub_realm
):
    hub_realm.add("jo@example.gov.uk", verified=False, credentials=True)

    with pytest.raises(UserAdminError, match="isn't verified"):
        app.invite("jo@example.gov.uk", "Jo", "Bloggs")
    assert realm.users == {}
    assert hub_realm.emails == []


def test_invite_someone_with_an_account_here_just_gives_access(app, realm, hub_realm):
    uid = realm.add("jo@example.gov.uk")  # e.g. made by signing in once

    result = app.invite("jo@example.gov.uk", "Jo", "Bloggs")

    assert result == users.InviteResult(uid, GRANTED)
    assert realm.groups[uid] == {USERS}
    assert hub_realm.users == {}


def test_invite_someone_with_access_changes_nothing(app, realm):
    uid = realm.add("jo@example.gov.uk", groups=[USERS])
    assert app.invite("jo@example.gov.uk", "Jo", "Bloggs") == users.InviteResult(
        uid, ALREADY
    )


@pytest.mark.parametrize(
    "email,first,last",
    [
        ("not-an-email", "Jo", "B"),
        ("jo @x.gov.uk", "Jo", "B"),
        ("jo@x.gov.uk", "", "B"),
        ("jo@x.gov.uk", "Jo", " "),
    ],
)
def test_invite_checks_its_input(app, realm, email, first, last):
    with pytest.raises(UserAdminError):
        app.invite(email, first, last)
    assert realm.users == {}


@pytest.mark.parametrize("step", ["link_identity", "execute_actions_email"])
def test_a_failed_invite_undoes_both_new_accounts(app, realm, hub_realm, step):
    target = hub_realm if step == "execute_actions_email" else realm
    target.fail[step] = KeycloakError("POST", "/x", 403)

    with pytest.raises(KeycloakError):
        app.invite("jo@example.gov.uk", "Jo", "Bloggs")
    assert realm.users == {}
    assert hub_realm.users == {}


def test_a_failed_invite_never_deletes_a_hub_account_it_didnt_make(
    app, realm, hub_realm
):
    hub_id = hub_realm.add("jo@example.gov.uk")
    realm.fail["link_identity"] = KeycloakError("POST", "/x", 403)

    with pytest.raises(KeycloakError):
        app.invite("jo@example.gov.uk", "Jo", "Bloggs")
    assert hub_id in hub_realm.users
    assert realm.users == {}


def test_a_failed_roll_back_still_raises_the_original_error(app, realm, hub_realm):
    realm.fail["link_identity"] = KeycloakError("POST", "/link", 403)
    realm.fail["delete_user"] = KeycloakError("DELETE", "/users", 500)

    with pytest.raises(KeycloakError, match="/link"):
        app.invite("jo@example.gov.uk", "Jo", "Bloggs")
    assert hub_realm.users == {}  # the hub side was still undone


# --- remove -------------------------------------------------------------------


def test_remove_deletes_an_account_used_only_for_this_app(app, realm, hub_realm):
    hub_id = hub_realm.add("jo@example.gov.uk")
    uid = realm.add("jo@example.gov.uk", groups=[USERS])

    assert app.remove(uid) == DELETED
    assert uid not in realm.users
    assert hub_id in hub_realm.users  # the hub sign-in is never touched


def test_remove_keeps_an_account_in_other_groups(app, realm):
    uid = realm.add("jo@example.gov.uk", groups=[USERS, "something-else"])

    assert app.remove(uid) == REMOVED
    assert realm.groups[uid] == {"something-else"}


def test_remove_refuses_admins(app, realm):
    uid = realm.add("boss@example.gov.uk", groups=[USERS, ADMINS])

    with pytest.raises(UserAdminError, match="admin"):
        app.remove(uid)
    assert realm.groups[uid] == {USERS, ADMINS}


def test_remove_someone_without_access_changes_nothing(app, realm):
    uid = realm.add("jo@example.gov.uk")
    assert app.remove(uid) == NOT_MEMBER
    assert uid in realm.users


def test_members_lists_the_users_group(app, realm):
    uid = realm.add("jo@example.gov.uk", groups=[USERS])
    realm.add("other@example.gov.uk")
    assert [m["id"] for m in app.members()] == [uid]


# --- AdminApi -----------------------------------------------------------------


def _resp(status=200, json=None, headers=None):
    r = mock.Mock(status_code=status, headers=headers or {}, text="")
    r.json.return_value = json
    return r


@pytest.fixture
def session():
    s = mock.Mock()
    s.post.return_value = _resp(json={"access_token": "tok", "expires_in": 300})
    return s


@pytest.fixture
def api(session):
    return AdminApi(
        "https://kc.example/",
        "https://admin.example",
        "my realm",
        "my-app",
        "s3cret",
        session=session,
    )


def test_admin_api_reuses_its_token_and_sends_a_user_agent(api, session):
    session.request.return_value = _resp(json=[])
    api.find_user_by_email("jo@example.gov.uk")
    api.find_user_by_email("jo@example.gov.uk")

    assert session.post.call_count == 1
    url = session.post.call_args.args[0]
    assert url == "https://kc.example/realms/my%20realm/protocol/openid-connect/token"
    headers = session.request.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer tok"
    assert headers["User-Agent"]


def test_admin_api_gets_a_new_token_near_expiry(api, session):
    session.request.return_value = _resp(json=[])
    now = [0.0]
    with mock.patch.object(users.time, "monotonic", lambda: now[0]):
        api.find_user_by_email("a@x.gov.uk")
        now[0] = 260  # token lasts 300s; still 40s left
        api.find_user_by_email("a@x.gov.uk")
        assert session.post.call_count == 1
        now[0] = 280  # under 30s left
        api.find_user_by_email("a@x.gov.uk")
    assert session.post.call_count == 2


def test_admin_api_find_by_email_needs_an_exact_match(api, session):
    session.request.return_value = _resp(
        json=[
            {"id": "1", "email": "jo@x.gov.uk.evil"},
            {"id": "2", "email": "Jo@X.gov.uk"},
        ]
    )
    assert api.find_user_by_email("jo@x.gov.uk")["id"] == "2"


def test_admin_api_create_returns_the_new_id(api, session):
    session.request.return_value = _resp(
        201, headers={"Location": "https://admin.example/admin/realms/r/users/abc-123"}
    )
    uid = api.create_user(
        "jo", "jo@x.gov.uk", "Jo", "B", groups=["/my-app-users"], email_verified=True
    )

    assert uid == "abc-123"
    body = session.request.call_args.kwargs["json"]
    assert body["groups"] == ["/my-app-users"] and body["emailVerified"] is True


def test_admin_api_raises_keycloak_errors(api, session):
    session.request.return_value = _resp(403)
    with pytest.raises(KeycloakError) as e:
        api.delete_user("abc")
    assert e.value.status == 403


def test_admin_api_reports_a_failed_token(api, session):
    session.post.return_value = _resp(401)
    with pytest.raises(KeycloakError) as e:
        api.get_user("abc")
    assert e.value.status == 401


def test_admin_api_unknown_group_is_a_clear_error(api, session):
    session.request.return_value = _resp(json=[{"id": "g", "name": "my-app-users-old"}])
    with pytest.raises(UserAdminError, match="doesn't exist"):
        api.group_id("my-app-users")
