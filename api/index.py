
import os
import re
import ssl
import time
import hmac
import secrets
import smtplib
import logging
from functools import wraps
from email.message import EmailMessage
from email.utils import formataddr
from html.parser import HTMLParser

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify
)

# ---------------- CONFIGURATION ----------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
    static_url_path="/static"
)

SECRET_KEY = os.environ.get("SESSION_SECRET")
if not SECRET_KEY:
    raise RuntimeError("SESSION_SECRET environment variable is required.")

app.secret_key = SECRET_KEY

LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")
if not LOGIN_PASSWORD:
    raise RuntimeError("LOGIN_PASSWORD environment variable is required.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=256 * 1024
)

MAX_RECIPIENTS = 25
MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200
SEND_INTERVAL_SECONDS = 1 / 3

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 20

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

EMAIL_PATTERN = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")


# ---------------- SECURITY ----------------

def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


def verify_csrf():
    submitted = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
    )
    expected = session.get("csrf_token", "")

    return bool(
        submitted and expected
        and hmac.compare_digest(str(submitted), str(expected))
    )


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if session.get("authenticated") is not True:
            if request.path.startswith("/send"):
                return jsonify({
                    "success": False,
                    "error": "Your session has expired. Please log in again."
                }), 401

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def valid_email(email):
    return bool(EMAIL_PATTERN.fullmatch(email.strip()))


# ---------------- EMAIL HELPERS ----------------

class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def get_text(self):
        return " ".join(self.parts)


def html_to_text(html):
    parser = TextExtractor()
    parser.feed(html)
    return parser.get_text().strip()


def parse_recipients(raw):
    entries = re.split(r"[\s,;]+", raw.strip())
    recipients = []
    seen = set()

    for item in entries:
        if not item:
            continue

        email = item.strip()

        if not valid_email(email):
            raise ValueError(f"Invalid email address: {email[:100]}")

        email = email.lower()

        if email not in seen:
            seen.add(email)
            recipients.append(email)

    if not recipients:
        raise ValueError("Please enter at least one recipient.")

    if len(recipients) > MAX_RECIPIENTS:
        raise ValueError(f"Maximum {MAX_RECIPIENTS} recipients are allowed per batch.")

    return recipients


def recipient_name(email):
    local_part = email.split("@", 1)[0]
    name = re.sub(r"[._+\-]+", " ", local_part)
    return name.strip().title() or "there"


def personalize(content, email):
    return (
        content
        .replace("{{name}}", recipient_name(email))
        .replace("{{email}}", email)
    )


def create_message(sender_name, sender_email, recipient, subject, body, is_html):
    message = EmailMessage()

    message["From"] = formataddr((sender_name, sender_email))
    message["To"] = recipient
    message["Subject"] = personalize(subject, recipient)

    personalized_body = personalize(body, recipient)

    if is_html:
        message.set_content(html_to_text(personalized_body) or " ")
        message.add_alternative(personalized_body, subtype="html")
    else:
        message.set_content(personalized_body)

    return message


# ---------------- ROUTES ----------------

@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("authenticated") is True:
        return redirect(url_for("index"))

    error = None

    if request.method == "POST":
        if not verify_csrf():
            error = "Security token expired. Please refresh the page."
        else:
            password = request.form.get("password", "")

            if hmac.compare_digest(password, LOGIN_PASSWORD):
                session.clear()
                session["authenticated"] = True
                session.permanent = True
                session["csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("index"))

            error = "Incorrect password. Please try again."

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not verify_csrf():
        return jsonify({"success": False, "error": "Invalid security token."}), 403

    session.clear()
    return redirect(url_for("login"))


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


# ---------------- SENDING ENGINE ----------------

@app.route("/send", methods=["POST"])
@login_required
def send_emails():

    if not verify_csrf():
        return jsonify({
            "success": False,
            "error": "Security verification failed. Refresh the page."
        }), 403

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid request data."}), 400

    try:
        sender_name = str(data.get("sender_name", "")).strip()
        sender_email = str(data.get("sender_email", "")).strip()
        app_password = str(data.get("app_password", "")).replace(" ", "")
        subject = str(data.get("subject", "")).strip()
        body = str(data.get("body", ""))
        raw_recipients = str(data.get("recipients", ""))
        is_html = data.get("is_html") is True
        consent = data.get("consent_confirmed") is True

        if not consent:
            raise ValueError("Please confirm that recipients have agreed to receive your emails.")

        if not sender_name or len(sender_name) > 100:
            raise ValueError("Enter a valid sender name (maximum 100 characters).")

        if any(char in sender_name for char in "\r\n"):
            raise ValueError("Sender name contains invalid characters.")

        if not valid_email(sender_email):
            raise ValueError("Enter a valid Gmail sender address.")

        if not app_password or len(app_password) < 8:
            raise ValueError("Enter your Gmail App Password.")

        if not subject or len(subject) > MAX_SUBJECT_LENGTH:
            raise ValueError("Subject is required and must be under 200 characters.")

        if any(char in subject for char in "\r\n"):
            raise ValueError("Subject contains invalid characters.")

        if not body.strip() or len(body) > MAX_BODY_LENGTH:
            raise ValueError("Message is required and must be under 50,000 characters.")

        recipients = parse_recipients(raw_recipients)

    except ValueError as error:
        return jsonify({"success": False, "error": str(error)}), 400

    sent = []
    failed = []
    last_started = None
    smtp = None

    try:
        context = ssl.create_default_context()

        smtp = smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT,
            context=context
        )

        smtp.login(sender_email, app_password)

        for recipient in recipients:

            # Maintain at least 1/3 second between send starts.
            if last_started is not None:
                elapsed = time.monotonic() - last_started
                wait_time = SEND_INTERVAL_SECONDS - elapsed

                if wait_time > 0:
                    time.sleep(wait_time)

            last_started = time.monotonic()

            try:
                message = create_message(
                    sender_name,
                    sender_email,
                    recipient,
                    subject,
                    body,
                    is_html
                )

                refused = smtp.send_message(message)

                if refused:
                    failed.append({
                        "email": recipient,
                        "reason": "SMTP server refused this recipient."
                    })
                else:
                    sent.append(recipient)

            except (smtplib.SMTPException, OSError, ValueError) as error:
                logger.warning("Email attempt failed for %s: %s", recipient, error)

                failed.append({
                    "email": recipient,
                    "reason": "Sending failed. Check SMTP connection and account limits."
                })

                # Do not automatically retry: delivery may be ambiguous.
                try:
                    smtp.noop()
                except Exception:
                    # A broken connection makes remaining attempts impossible.
                    remaining = recipients[len(sent) + len(failed):]
                    for pending in remaining:
                        failed.append({
                            "email": pending,
                            "reason": "Not attempted because the SMTP connection was lost."
                        })
                    break

    except (smtplib.SMTPException, OSError) as error:
        logger.error("SMTP connection error: %s", error)

        # Connection/login failures happen before the sending loop.
        if not sent and not failed:
            failed = [
                {
                    "email": recipient,
                    "reason": "SMTP login or connection failed. Check Gmail App Password."
                }
                for recipient in recipients
            ]

    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass

    total = len(recipients)
    attempted_or_accounted = len(sent) + len(failed)
    pending = max(0, total - attempted_or_accounted)

    return jsonify({
        "success": len(sent) > 0,
        "total": total,
        "sent_count": len(sent),
        "failed_count": len(failed),
        "pending_count": pending,
        "sent": sent,
        "failed": failed,
        "message": (
            "Sending process completed."
            if pending == 0
            else "Sending stopped before all recipients could be processed."
        )
    })


# ---------------- ERROR HANDLERS ----------------

@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "success": False,
        "error": "Request is too large."
    }), 413


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/send"):
        return jsonify({"success": False, "error": "Endpoint not found."}), 404
    return "Page not found.", 404


@app.errorhandler(500)
def server_error(error):
    logger.exception("Unexpected server error")
    if request.path.startswith("/send"):
        return jsonify({
            "success": False,
            "error": "An internal server error occurred."
        }), 500
    return "An internal server error occurred.", 500
