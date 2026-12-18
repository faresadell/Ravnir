"""Outgoing email. Two transports:

- OutboxMailer writes each message as an .eml file into a directory (development, tests, and a manual fallback);
- SmtpMailer sends through any SMTP provider (Resend, Postmark, Amazon SES, Mailgun, Google Workspace...) over TLS.

Links in messages carry single-use tokens; the token is never logged."""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

log = logging.getLogger("argus.portal.mail")


def build_message(*, sender: str, sender_name: str, to: str, subject: str, text: str, html: str) -> EmailMessage:
    m = EmailMessage()
    m["From"] = formataddr((sender_name, sender))
    m["To"] = to
    m["Subject"] = subject
    m["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    m.set_content(text)
    m.add_alternative(html, subtype="html")
    return m


class OutboxMailer:
    def __init__(self, directory: str) -> None:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.directory = directory

    def send(self, msg: EmailMessage) -> None:
        name = f"{time.time_ns()}.eml"
        fd = os.open(os.path.join(self.directory, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(bytes(msg))
        log.info("mail to %s written to the outbox (%s)", msg["To"], msg["Subject"])


class SmtpMailer:
    def __init__(self, host: str, port: int, username: str, password: str, *, implicit_tls: bool = False, timeout: float = 20) -> None:
        self.host, self.port, self.username, self.password = host, port, username, password
        self.implicit_tls, self.timeout = implicit_tls, timeout

    def send(self, msg: EmailMessage) -> None:
        ctx = ssl.create_default_context()
        if self.implicit_tls:
            s = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            s = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            s.starttls(context=ctx)                 # never sends credentials or mail over a plain connection
        try:
            if self.username:
                s.login(self.username, self.password)
            s.send_message(msg)
        finally:
            try:
                s.quit()
            except smtplib.SMTPException:
                pass
        log.info("mail to %s sent (%s)", msg["To"], msg["Subject"])
