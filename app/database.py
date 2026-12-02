from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.pool import StaticPool
from app.config import settings

connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}
engine_options = {"poolclass": StaticPool} if settings.DATABASE_URL in {"sqlite://", "sqlite:///:memory:"} else {}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False,
    **engine_options
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    """FastAPI dependency that yields a SQLAlchemy database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    """Initializes all database tables registered with Base."""
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=engine)

    # Add lightweight SQLite column migrations for databases created by older versions.
    if engine.dialect.name == "sqlite":
        with engine.begin() as connection:
            columns = connection.exec_driver_sql("PRAGMA table_info(users)").fetchall()
            if columns and not any(column[1] == "selected_demo" for column in columns):
                connection.exec_driver_sql(
                    "ALTER TABLE users ADD COLUMN selected_demo VARCHAR(50)"
                )
