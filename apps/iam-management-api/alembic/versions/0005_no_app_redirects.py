"""Built-in apps sign in with their own forms: clear their redirect and post-logout URLs.

Databases seeded before this change still list the old callback URLs for these apps; auth-service
no longer registers any, so the catalog shouldn't show them either.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.core.seed_data import LOKOON_APPLICATIONS, stable_uuid

revision: str = "0005_no_app_redirects"
down_revision: str | Sequence[str] | None = "0004_rename_idp_columns"
branch_labels = None
depends_on = None


def upgrade() -> None:
    ids = [stable_uuid("app", a["client_id"]) for a in LOKOON_APPLICATIONS]
    op.execute(
        sa.text(
            "UPDATE applications SET allowed_redirect_uris = '[]'::jsonb, logout_redirect_uris = '[]'::jsonb "
            "WHERE id = ANY(:ids)"
        ).bindparams(ids=ids)
    )


def downgrade() -> None:
    pass  # the old callback URLs aren't registered in auth-service any more
