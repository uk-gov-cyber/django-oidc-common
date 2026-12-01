from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from oidc_common.auth import legacy_username


class Command(BaseCommand):
    help = (
        "List users made by django-oidc-common 0.2 or earlier (matched by email) "
        "that no sign-in has linked to a Keycloak sub yet. With --deactivate, "
        "stop them signing in."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--deactivate",
            action="store_true",
            help="Set is_active = False on each one listed.",
        )

    def handle(self, *args, deactivate=False, **options):
        model = get_user_model()
        field = model.USERNAME_FIELD
        legacy = [
            user
            for user in model.objects.exclude(email="").filter(is_active=True)
            if getattr(user, field) == legacy_username(user.email)
        ]
        for user in legacy:
            self.stdout.write(f"{user.pk}\t{user.email}")
            if deactivate:
                user.is_active = False
                user.save(update_fields=["is_active"])
        verb = "Deactivated" if deactivate else "Found"
        self.stdout.write(
            f"{verb} {len(legacy)} users not yet linked to a Keycloak sub."
        )
