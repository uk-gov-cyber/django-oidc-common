from django.core.checks import run_checks
from django.test import override_settings


def _ids():
    return [m.id for m in run_checks()]


@override_settings(OIDC_USE_PKCE=True)
def test_no_warning_with_pkce():
    assert "oidc_common.W001" not in _ids()


@override_settings(OIDC_USE_PKCE=False)
def test_warns_without_pkce():
    assert "oidc_common.W001" in _ids()


def test_no_role_warning_by_default():
    assert "oidc_common.W002" not in _ids()


@override_settings(OIDC_REQUIRED_ROLE=None)
def test_warns_when_role_check_off():
    assert "oidc_common.W002" in _ids()
