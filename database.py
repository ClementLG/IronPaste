# ironpaste/database.py

from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
migrate = Migrate()


class Paste(db.Model):
    """
    Represents a stored paste.

    Privacy by design:
    - No creation timestamp or author IP is stored.
    - For encrypted pastes, `language` is always NULL (stored inside the
      client-side encrypted payload instead).
    - `delete_token_hash` stores only the SHA-256 hex digest of a 256-bit
      random deletion token returned once to the creator.
    """

    __tablename__ = "pastes"

    id = db.Column(db.String(32), primary_key=True)
    content = db.Column(db.Text, nullable=False)
    content_size = db.Column(db.Integer, nullable=False, default=0)
    is_encrypted = db.Column(db.Boolean, nullable=False, default=True)
    language = db.Column(db.String(32), nullable=True)
    delete_token_hash = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    max_reads = db.Column(db.Integer, nullable=True)
    read_count = db.Column(db.Integer, nullable=False, default=0)

    def __repr__(self) -> str:
        return f"<Paste {self.id}>"
