from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()

class FileOperation(db.Model):
    __tablename__ = "file_operations"
    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255))
    operation_type = db.Column(db.String(20))
    algorithm = db.Column(db.String(50), default="AES-256-GCM")
    file_size = db.Column(db.BigInteger)
    operation_status = db.Column(db.String(30))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
