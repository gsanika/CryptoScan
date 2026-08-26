from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
)
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
import os


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_PATH = os.path.join(BASE_DIR, "cryptoscan.db")

DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)

    username = Column(
        String(100),
        unique=True,
        nullable=False,
    )

    password_hash = Column(
        String(255),
        nullable=False,
    )

    role = Column(
        String(20),
        nullable=False,
        default="developer",
    )


class Repository(Base):
    __tablename__ = "repositories"

    id = Column(Integer, primary_key=True)

    name = Column(
        String(255),
        nullable=False,
    )

    path = Column(
        String(1000),
        nullable=False,
    )

    owner_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True,
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
    )


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(100), primary_key=True)

    repo_id = Column(
        Integer,
        ForeignKey("repositories.id"),
        nullable=False,
    )

    status = Column(
        String(50),
        default="queued",
    )

    findings_json = Column(
        Text,
        nullable=True,
    )

    cbom_json = Column(
        Text,
        nullable=True,
    )

    signature_hex = Column(
        Text,
        nullable=True,
    )

    signer_public_key = Column(
        Text,
        nullable=True,
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
    )


def init_db():
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")