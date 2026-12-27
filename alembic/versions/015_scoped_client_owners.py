"""Index the worker's sparse scan for tenant-owned clients."""

from alembic import op
from sqlalchemy import text

revision = "015"
down_revision = "014"
branch_labels = None
depends_on = None

_INDEX = "ix_clients_non_default_owner"
_PREDICATE = "scope NOT IN ('default', '')"


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        op.execute(text(
            f"CREATE INDEX IF NOT EXISTS {_INDEX} ON clients (scope, core_id, id) WHERE {_PREDICATE}"
        ))


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        op.execute(text(f"DROP INDEX IF EXISTS {_INDEX}"))
