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


@register()
def role_required(app_configs, **kwargs):
    """Warn when OIDC_REQUIRED_ROLE is off, so anyone in the realm can sign in."""
    from .auth import required_role

    if required_role():
        return []
    return [
        Warning(
            "OIDC_REQUIRED_ROLE is off, so everyone who can sign in to the "
            "realm can sign in to this app. (with a hub, everyone in user-hub)",
            hint="Remove OIDC_REQUIRED_ROLE to require the client's 'access' "
            "role, or set it to the client role this app needs.",
            id="oidc_common.W002",
        )
    ]


@register()
def legacy_linking(app_configs, **kwargs):
    """Warn while OIDC_LINK_LEGACY_USERS is on: it's only for moving to 0.3."""
    from .auth import link_legacy_users

    if not link_legacy_users():
        return []
    return [
        Warning(
            "OIDC_LINK_LEGACY_USERS is on, so a sign-in can take over a user "
            "made by version 0.2 or earlier for the same email address.",
            hint="Turn it off once everyone has signed in since the upgrade. "
            "'python manage.py oidc_legacy_users' lists users not yet linked.",
            id="oidc_common.W003",
        )
    ]
