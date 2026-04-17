# models.py
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import uuid

db = SQLAlchemy()

def gen_uuid():
    return str(uuid.uuid4())

class FileRecord(db.Model):
    __tablename__ = "file_records"
    id = db.Column(db.String, primary_key=True, default=gen_uuid)
    filename = db.Column(db.String, nullable=False)       # original name
    stored_name = db.Column(db.String, nullable=False)    # filename on disk
    sender_email = db.Column(db.String, nullable=False)
    wrapped_file_key = db.Column(db.LargeBinary, nullable=False)  # encrypted per-file key
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)

class OTPRecord(db.Model):
    __tablename__ = "otp_records"
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.String, db.ForeignKey('file_records.id'), nullable=False)
    otp_hash = db.Column(db.String, nullable=False)   # store hash
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, default=False)
