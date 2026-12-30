
import smtplib
from email.message import EmailMessage

from app.config import (
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    EMAIL_FROM
)


def send_verification_email(
    recipient_email: str,
    verification_code: str
):
    message = EmailMessage()

    message["Subject"] = "Password Reset Verification Code"
    message["From"] = EMAIL_FROM
    message["To"] = recipient_email

    message.set_content(
        f"""
Hello,

We received a request to reset your password.

Your password verification code is:

{verification_code}

This code is valid for 15 minutes.

If you did not request a password reset,
please ignore this email.

Regards,
Credential Sharing Detection Team
"""
    )

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()

        server.login(
            SMTP_USERNAME,
            SMTP_PASSWORD
        )

        server.send_message(message)
