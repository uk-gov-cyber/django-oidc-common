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
