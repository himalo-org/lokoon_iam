"""Rename user_profiles.<legacy>_user_id to idp_user_id (no-op on fresh databases)."""

from alembic import op

revision: str = "20261208_0002"
down_revision: str | None = "20261206_0001"
branch_labels = None
depends_on = None

LEGACY = "keycloak"


def _rename(old: str, new: str) -> None:
    op.execute(f"""
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = 'user_profiles'
               AND column_name = '{old}_user_id') THEN
    ALTER TABLE user_profiles RENAME COLUMN {old}_user_id TO {new}_user_id;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'user_profiles_{old}_user_id_key') THEN
    ALTER TABLE user_profiles RENAME CONSTRAINT user_profiles_{old}_user_id_key TO user_profiles_{new}_user_id_key;
  END IF;
END $$;""")
    op.execute(f"ALTER INDEX IF EXISTS ix_user_profiles_{old}_user_id RENAME TO ix_user_profiles_{new}_user_id")


def upgrade() -> None:
    _rename(LEGACY, "idp")


def downgrade() -> None:
    _rename("idp", LEGACY)
