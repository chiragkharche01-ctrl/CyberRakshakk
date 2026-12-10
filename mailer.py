"""Outgoing e-mail. EMAIL_BACKEND=smtp (real delivery) or console (development only, prints the message)."""
import ssl
import smtplib
import logging
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import config as C

log = logging.getLogger("cyberrakshak")


class MailError(Exception):
    pass


def send_mail(to: str, subject: str, text: str, html: str = None):
    if C.EMAIL_BACKEND == "console":
        # Development convenience only (blocked in production by config.py).
        log.warning("[DEV MAIL] to=%s subject=%s\n%s", to, subject, text)
        return
    if not C.SMTP_HOST:
        raise MailError("SMTP_HOST is not configured")
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = C.SMTP_FROM, to, subject
    m["Date"], m["Message-ID"] = formatdate(localtime=False), make_msgid(domain="cyberrakshak")
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    try:
        ctx = ssl.create_default_context()
        if C.SMTP_SECURITY == "ssl":
            s = smtplib.SMTP_SSL(C.SMTP_HOST, C.SMTP_PORT, timeout=C.SMTP_TIMEOUT, context=ctx)
        else:
            s = smtplib.SMTP(C.SMTP_HOST, C.SMTP_PORT, timeout=C.SMTP_TIMEOUT)
            if C.SMTP_SECURITY == "starttls":
                s.starttls(context=ctx)
        with s:
            if C.SMTP_USER:
                s.login(C.SMTP_USER, C.SMTP_PASSWORD)
            s.send_message(m)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        log.error("SMTP delivery failed: %s", type(e).__name__)   # never log credentials or message body
        raise MailError(type(e).__name__)


def _wrap(title, body_html):
    return (f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:auto;color:#0f1b2e'>"
            f"<h2 style='color:#0f766e'>Cyber<span style='color:#0b1b34'>Rakshak</span></h2><h3>{title}</h3>{body_html}"
            f"<p style='color:#64748b;font-size:12px'>If you did not request this, you can safely ignore this email.</p></div>")


def send_code(to: str, code: str, purpose: str):
    mins = C.OTP_TTL // 60
    what = "finish creating your CyberRakshak account" if purpose == "signup" else "verify your email address"
    send_mail(to, f"Your CyberRakshak verification code: {code}",
              f"Use this one-time code to {what}:\n\n    {code}\n\nIt expires in {mins} minutes and can be used once. "
              f"CyberRakshak staff will never ask for this code.\n\nIf you did not request it, ignore this email.",
              _wrap("Your verification code", f"<p>Use this one-time code to {what}:</p>"
                    f"<p style='font-size:30px;letter-spacing:6px;font-weight:700'>{code}</p>"
                    f"<p>It expires in {mins} minutes and works once.</p>"))


def send_reset(to: str, link: str):
    mins = C.RESET_TTL // 60
    send_mail(to, "Reset your CyberRakshak password",
              f"We received a request to reset your password.\n\nOpen this link (valid {mins} minutes, single use):\n{link}\n\n"
              f"If you did not request this, ignore this email; your password will not change.",
              _wrap("Reset your password", f"<p>Click to choose a new password (valid {mins} minutes, single use):</p>"
                    f"<p><a href='{link}' style='background:#0d9488;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none'>Reset password</a></p>"
                    f"<p style='font-size:12px;word-break:break-all'>{link}</p>"))
