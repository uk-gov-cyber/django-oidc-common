from django.conf import settings
from django.core.checks import Warning, register


@register()
def pkce_enabled(app_configs, **kwargs):
    """Warn when OIDC_USE_PKCE is off; Keycloak will require PKCE."""
    if getattr(settings, "OIDC_USE_PKCE", False) is True:
        return []
    return [
        Warning(
            "OIDC_USE_PKCE isn't True, so sign-in will fail once Keycloak "
            "requires PKCE of this app's client.",
            hint="Set OIDC_USE_PKCE = True in settings.py. "
            "mozilla-django-oidc then uses S256.",
            id="oidc_common.W001",
        )
    ]
