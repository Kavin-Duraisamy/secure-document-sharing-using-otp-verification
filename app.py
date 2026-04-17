# app.py
import os
import secrets
import hmac
import hashlib
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta

from flask import Flask, request, render_template, send_file
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from email_validator import validate_email, EmailNotValidError
import traceback
from markupsafe import Markup
from utils_crypto import (
    make_fernet_from_master,
    generate_file_key,
    encrypt_bytes,
    decrypt_bytes,
    wrap_file_key,
    unwrap_file_key,
)
from models import db, FileRecord, OTPRecord

# load environment variables from .env
load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'secure_docs.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# load env values
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(16)
MASTER_KEY = os.getenv("MASTER_KEY")
if not MASTER_KEY:
    raise RuntimeError("MASTER_KEY not set in environment (.env)")

master_fernet = make_fernet_from_master(MASTER_KEY)

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
FROM_EMAIL = os.getenv("FROM_EMAIL", SMTP_USER)
BASE_URL = os.getenv("BASE_URL")

# initialize DB
db.init_app(app)

# helper functions
def hash_otp(otp: str) -> str:
    secret = app.secret_key
    return hmac.new(secret.encode(), otp.encode(), hashlib.sha256).hexdigest()

def send_otp_email(to_email: str, file_id: str, otp: str):
    """
    Sends OTP via SMTP. If SMTP_USER is not configured (dev), print OTP to console.
    """
    if not SMTP_USER or SMTP_USER.lower() in ("", "test"):
        print(f"[DEV OTP] file={file_id} to={to_email} OTP={otp}")
        return

    msg = EmailMessage()
    msg['Subject'] = f"OTP to open file {file_id}"
    msg['From'] = FROM_EMAIL
    msg['To'] = to_email
    msg.set_content(
        f"An OTP was requested to open your shared file (id: {file_id}).\n\n"
        f"OTP: {otp}\nIt will expire in 5 minutes.\n\nIf you didn't request this, ignore."
    )
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as smtp:
        smtp.starttls()
        smtp.login(SMTP_USER, SMTP_PASS)
        smtp.send_message(msg)

# Routes
@app.route('/')
def index():
    return render_template('upload.html')

@app.route('/access')
def receiver_access():
    return render_template('request_access.html')


@app.route('/upload', methods=['POST'])
def upload_file():
    print("=== UPLOAD REQUEST RECEIVED ===")
    print("Remote addr:", request.remote_addr)
    print("Headers:", dict(request.headers))
    print("Form keys:", list(request.form.keys()))
    print("Files keys:", list(request.files.keys()))

    try:
        file = request.files.get('file')
        sender_email = request.form.get('sender_email', '').strip()

        if not file or file.filename == '':
            return render_template('view_link.html', error="No file provided. Please choose a file.")

        # validate email
        try:
            validate_email(sender_email)
        except EmailNotValidError:
            return render_template('view_link.html', error="Invalid sender email. Please provide a valid email.")

        filename = secure_filename(file.filename)
        data = file.read()
        print(f"Read {len(data)} bytes from uploaded file: {filename}")

        # encrypt file (may raise)
        file_key = generate_file_key()
        encrypted = encrypt_bytes(data, file_key)   # may raise
        wrapped_key = wrap_file_key(file_key, master_fernet)

        stored_name = secrets.token_hex(16) + ".enc"
        stored_path = os.path.join(UPLOAD_FOLDER, stored_name)
        with open(stored_path, 'wb') as f:
            f.write(encrypted)
        print("Saved encrypted file to:", stored_path)

        # store DB record
        rec = FileRecord(filename=filename, stored_name=stored_name,
                         sender_email=sender_email, wrapped_file_key=wrapped_key)
        db.session.add(rec)
        db.session.commit()
        print("DB record created id=", rec.id)

        return render_template('view_link.html', file_id=rec.id, base_url=BASE_URL)

    except Exception as e:
        # Print full traceback to server console
        print("!!! Exception during upload !!!")
        traceback.print_exc()
        # Show a safe error to user and include the exception message for debugging
        err_msg = f"Server error during file upload: {str(e)}"
        # If you want HTML formatted stacktrace to appear in the page (dev only), include below:
        tb_html = Markup("<pre>" + traceback.format_exc() + "</pre>")
        return render_template('view_link.html', error=err_msg, traceback=tb_html), 500
@app.route('/request_access', methods=['GET', 'POST'])
def request_access():
    if request.method == 'GET':
        return render_template('request_access.html')
    file_id = request.form.get('file_id', '').strip()
    receiver_email = request.form.get('receiver_email', '').strip()
    if not file_id:
        return render_template('request_access.html', error="Provide File ID.")
    rec = FileRecord.query.get(file_id)
    if not rec:
        return render_template('request_access.html', error="File not found.")
    # generate OTP
    otp = f"{secrets.randbelow(10**6):06d}"
    otp_hash = hash_otp(otp)
    now = datetime.utcnow()
    expires = now + timedelta(minutes=5)
    otp_rec = OTPRecord(file_id=file_id, otp_hash=otp_hash, created_at=now, expires_at=expires, used=False)
    db.session.add(otp_rec)
    db.session.commit()

    try:
        send_otp_email(rec.sender_email, file_id, otp)
    except Exception as e:
        db.session.delete(otp_rec)
        db.session.commit()
        return render_template('request_access.html', error=f"Failed to send OTP: {e}")

    return render_template('enter_otp.html', file_id=file_id)

@app.route('/verify_otp', methods=['POST'])
def verify_otp():
    file_id = request.form.get('file_id', '').strip()
    otp = request.form.get('otp', '').strip()
    if not file_id or not otp:
        return render_template('enter_otp.html', file_id=file_id, error="Missing fields.")
    rec = FileRecord.query.get(file_id)
    if not rec:
        return render_template('enter_otp.html', file_id=file_id, error="File not found.")
    now = datetime.utcnow()
    otp_recs = OTPRecord.query.filter_by(file_id=file_id, used=False).all()
    matched = None
    otp_hash_try = hash_otp(otp)
    for r in otp_recs:
        if r.expires_at >= now and hmac.compare_digest(r.otp_hash, otp_hash_try):
            matched = r
            break
    if not matched:
        return render_template('enter_otp.html', file_id=file_id, error="Invalid or expired OTP.")

    matched.used = True
    db.session.commit()

    expiry_ts = int((datetime.utcnow() + timedelta(minutes=2)).timestamp())
    payload = f"{file_id}|{expiry_ts}"
    sig = hmac.new(app.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    signed = f"{payload}|{sig}"
    download_url = f"{BASE_URL}/download?token={signed}"
    return render_template('view_link.html', download_url=download_url, base_url=BASE_URL)

@app.route('/download')
def download():
    token = request.args.get('token', '')
    if not token:
        return render_template('view_link.html', error="Missing download token.")
    parts = token.split("|")
    if len(parts) != 3:
        return render_template('view_link.html', error="Invalid token format.")
    file_id, expiry_ts_str, sig = parts
    payload = f"{file_id}|{expiry_ts_str}"
    expected_sig = hmac.new(app.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        return render_template('view_link.html', error="Invalid token signature.")
    if int(expiry_ts_str) < int(datetime.utcnow().timestamp()):
        return render_template('view_link.html', error="Download token expired.")
    rec = FileRecord.query.get(file_id)
    if not rec:
        return render_template('view_link.html', error="File not found.")
    stored_path = os.path.join(UPLOAD_FOLDER, rec.stored_name)
    if not os.path.exists(stored_path):
        return render_template('view_link.html', error="Stored file missing.")
    with open(stored_path, 'rb') as f:
        enc = f.read()
    try:
        file_key = unwrap_file_key(rec.wrapped_file_key, master_fernet)
        decrypted = decrypt_bytes(enc, file_key)
    except Exception as e:
        return render_template('view_link.html', error=f"Decryption failed: {e}")

    from io import BytesIO
    bio = BytesIO(decrypted)
    bio.seek(0)
    return send_file(bio, as_attachment=True, download_name=rec.filename, mimetype='application/octet-stream')

# Ensure DB created and run
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(host="0.0.0.0", port=5000)