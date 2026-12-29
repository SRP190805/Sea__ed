import hashlib, io, os, secrets
from flask import Flask, render_template, request, send_file, session, abort, flash
from werkzeug.utils import secure_filename
from database.models import db, FileOperation
from encryption import parse, FIXED
from encryption.encrypt import seal
from encryption.decrypt import unseal

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_hex(32), MAX_CONTENT_LENGTH=20*1024*1024,
                  SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///database.db"))
db.init_app(app)
with app.app_context():
    db.create_all()

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

@app.errorhandler(413)
def too_large(_):
    flash("That file is too large. The limit is 20 MB.")
    return render_template("work.html", mode="encrypt", label=None), 413

def log(name, kind, size, ok):
    db.session.add(FileOperation(original_filename=name, operation_type=kind,
                   file_size=size, operation_status="Success" if ok else "Failed"))
    db.session.commit()

def seal_code(data):
    """Short fingerprint of the whole envelope, to compare over a phone call."""
    h = hashlib.sha256(data).hexdigest()[:16].upper()
    return "-".join(h[i:i+4] for i in range(0, 16, 4))

def download(data, name):
    return send_file(io.BytesIO(data), as_attachment=True, download_name=name,
                     mimetype="application/octet-stream")

@app.route("/")
def index():
    q = FileOperation.query
    count = lambda k: q.filter_by(operation_type=k, operation_status="Success").count()
    return render_template("index.html", enc=count("Encrypt"), dec=count("Decrypt"),
                           rows=q.order_by(FileOperation.id.desc()).limit(5).all())

@app.route("/history")
def history():
    return render_template("history.html",
        rows=FileOperation.query.order_by(FileOperation.id.desc()).all())

@app.route("/<any(encrypt,decrypt,inspect):mode>", methods=["GET", "POST"])
def work(mode):
    label = code = None
    if request.method == "POST":
        f = request.files.get("file")
        name = secure_filename(f.filename) if f else ""
        data = f.read() if name else b""
        pw = request.form.get("password", "")
        try:
            if not name:
                raise ValueError("Choose a file first.")
            if mode == "inspect":
                label, code = parse(data)[2], seal_code(data)
            elif mode == "encrypt":
                if len(pw) < 8 or pw != request.form.get("confirm"):
                    raise ValueError("Passwords must match and have 8 or more characters.")
                out = seal(data, name, pw, request.form.get("to", ""), request.form.get("note", ""))
                log(name, "Encrypt", len(data), True)
                return download(out, name + ".enc")
            else:
                if not pw:
                    raise ValueError("Enter the password.")
                try:
                    original, plain, _ = unseal(data, pw)
                except ValueError:
                    log(name, "Decrypt", len(data), False)
                    raise
                log(original, "Decrypt", len(plain), True)
                return download(plain, secure_filename(original) or "restored")
        except ValueError as e:
            flash(str(e))
    return render_template("work.html", mode=mode, label=label, code=code)

@app.route("/tamper", methods=["POST"])
def tamper():
    """Client demo: forge the label so they can watch decryption refuse it."""
    f = request.files.get("file")
    data = f.read() if f else b""
    try:
        header = parse(data)[3]
    except ValueError as e:
        flash(str(e))
        return render_template("work.html", mode="inspect", label=None)
    forged = bytearray(data)
    forged[len(header) - 3] ^= 1   # flip one bit inside the note text
    return download(bytes(forged), "forged.enc")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
