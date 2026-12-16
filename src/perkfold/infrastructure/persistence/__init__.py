"""Persistence adapters and plug-and-play DSN factories for perkfold-oss."""

from perkfold.infrastructure.persistence.factory import (
    create_perkfold_ledger,
    create_perkfold_store,
)
from perkfold.infrastructure.persistence.postgres_connection import (
    is_postgres_dsn,
    normalize_sqlite_path,
)
from perkfold.infrastructure.persistence.postgres_ledger import PostgresPerkfoldLedger
from perkfold.infrastructure.persistence.postgres_store import PostgresPerkfoldStore
from perkfold.infrastructure.persistence.sqlite_ledger import PerkfoldSQLiteLedger
from perkfold.infrastructure.persistence.sqlite_store import PerkfoldStore

__all__ = [
    "PerkfoldSQLiteLedger",
    "PerkfoldStore",
    "PostgresPerkfoldLedger",
    "PostgresPerkfoldStore",
    "create_perkfold_ledger",
    "create_perkfold_store",
    "is_postgres_dsn",
    "normalize_sqlite_path",
]
