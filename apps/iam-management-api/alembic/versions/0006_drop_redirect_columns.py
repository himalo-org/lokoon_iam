"""Apps sign in with their own forms: drop the redirect and post-logout URL columns.

Nothing reads them any more; auth-service refuses redirect URLs (ADR 0007).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_drop_redirect_columns"
down_revision: str | Sequence[str] | None = "0005_no_app_redirects"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("applications", "allowed_redirect_uris")
    op.drop_column("applications", "logout_redirect_uris")


def downgrade() -> None:
    for col in ("allowed_redirect_uris", "logout_redirect_uris"):
        op.add_column(
            "applications",
            sa.Column(col, postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        )
