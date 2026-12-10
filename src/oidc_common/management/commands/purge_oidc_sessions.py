from django.core.management.base import BaseCommand

from oidc_common.backchannel import purge_stale_sessions


class Command(BaseCommand):
    help = (
        "Delete OIDCSession rows whose Django session has ended or that are older "
        "than OIDC_SESSION_MAX_AGE. Sign-ins also do this, at most hourly."
    )

    def handle(self, *args, **options):
        self.stdout.write(f"Deleted {purge_stale_sessions()} OIDCSession rows.")
