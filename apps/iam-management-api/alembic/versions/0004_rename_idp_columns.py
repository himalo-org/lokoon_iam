"""Rename columns/indexes named after the previous IdP product to idp_*.

Fresh databases already get the new names from 0001/0003; this only renames when the legacy
names exist (databases created before the auth-service cut-over).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004_rename_idp_columns"
down_revision: str | Sequence[str] | None = "0003_application_auth_isolation"
branch_labels = None
depends_on = None

LEGACY = "keycloak"
COLUMNS = [
    ("account_migration_mappings", "user_id"),
    ("applications", "client_uuid"),
    ("applications", "realm"),
    ("groups", "group_id"),
    ("service_accounts", "service_account_user_id"),
]
INDEXES = [("applications", "realm"), ("account_migration_mappings", "user_id")]


def _rename(old: str, new: str) -> None:
    for table, col in COLUMNS:
        op.execute(f"""
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = '{table}' AND column_name = '{old}_{col}') THEN
    ALTER TABLE {table} RENAME COLUMN {old}_{col} TO {new}_{col};
  END IF;
END $$;""")
    for table, col in INDEXES:
        op.execute(f"ALTER INDEX IF EXISTS ix_{table}_{old}_{col} RENAME TO ix_{table}_{new}_{col}")


def upgrade() -> None:
    _rename(LEGACY, "idp")


def downgrade() -> None:
    _rename("idp", LEGACY)
