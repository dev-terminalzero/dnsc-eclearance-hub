from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, DeclarativeBase, Session
from core.config import settings

# check_same_thread is a SQLite-only argument; passing it for other backends
# (e.g. PostgreSQL) makes create_engine fail.
_is_sqlite = settings.DATABASE_URL.startswith("sqlite")

engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True,
)


def set_sqlite_pragma(dbapi_connection, connection_record) -> None:
    """Apply the SQLite PRAGMAs to one new DB-API connection.

    Registered against *this* engine rather than the ``Engine`` class: a
    class-level listener would also reconfigure every other engine in the
    process (tests, Alembic, sibling apps), which is surprising and can break
    their isolation.
    """
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()


if _is_sqlite:
    event.listen(engine, "connect", set_sqlite_pragma)


SessionLocal = sessionmaker(autocommit=False, autoflush=True, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
