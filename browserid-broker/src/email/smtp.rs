//! SMTP-based email sender for production

use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::authentication::Credentials,
    Address, Message, SmtpTransport, Transport,
};

use super::EmailSender;

/// Configuration for SMTP email sending
#[derive(Debug, Clone)]
pub struct SmtpConfig {
    /// SMTP server host (e.g., "smtp.resend.com")
    pub host: String,
    /// SMTP server port (typically 465 for TLS, 587 for STARTTLS)
    pub port: u16,
    /// SMTP username
    pub username: String,
    /// SMTP password (or API key for services like Resend)
    pub password: String,
    /// From email address
    pub from_email: String,
    /// From name (optional)
    pub from_name: Option<String>,
}

impl SmtpConfig {
    /// Create config from environment variables
    ///
    /// Required:
    /// - SMTP_HOST
    /// - SMTP_USERNAME
    /// - SMTP_PASSWORD
    /// - SMTP_FROM_EMAIL
    ///
    /// Optional:
    /// - SMTP_PORT (default: 465)
    /// - SMTP_FROM_NAME
    pub fn from_env() -> Option<Self> {
        // Helper to get non-empty env var
        fn get_env(key: &str) -> Option<String> {
            std::env::var(key).ok().filter(|s| !s.is_empty())
        }

        let host = get_env("SMTP_HOST")?;
        let username = get_env("SMTP_USERNAME")?;
        let password = get_env("SMTP_PASSWORD")?;
        let from_email = get_env("SMTP_FROM_EMAIL")?;

        let port = std::env::var("SMTP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(465);

        let from_name = std::env::var("SMTP_FROM_NAME").ok();

        Some(Self {
            host,
            port,
            username,
            password,
            from_email,
            from_name,
        })
    }
}

/// SMTP email sender for production use
pub struct SmtpEmailSender {
    transport: SmtpTransport,
    from: Mailbox,
}

/// The sender as a mailbox. The name is whatever the operator wrote: it is
/// passed as a display name, so the mail library quotes or encodes it, and
/// "BrowserID (staging)" or a name with a comma is as good as any other.
/// Writing `Name <address>` as text and parsing it back refused such names
/// at the first send.
fn from_mailbox(name: Option<&str>, email: &str) -> Result<Mailbox, String> {
    let address: Address = email
        .parse()
        .map_err(|e| format!("SMTP_FROM_EMAIL is not an email address: {e}"))?;
    let name = name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_string);
    Ok(Mailbox::new(name, address))
}

impl SmtpEmailSender {
    /// Create a new SMTP email sender
    pub fn new(config: SmtpConfig) -> Result<Self, String> {
        // Before the connection test: a bad sender stops the start, not the first send.
        let from = from_mailbox(config.from_name.as_deref(), &config.from_email)?;
        let creds = Credentials::new(config.username, config.password);

        let transport = SmtpTransport::relay(&config.host)
            .map_err(|e| format!("Failed to create SMTP transport: {}", e))?
            .port(config.port)
            .credentials(creds)
            .build();

        // Test the connection
        transport
            .test_connection()
            .map_err(|e| format!("SMTP connection test failed: {}", e))?;

        tracing::info!(host = %config.host, port = config.port, "SMTP connection established");

        Ok(Self { transport, from })
    }

    fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<(), String> {
        let to_addr = to
            .parse()
            .map_err(|e| format!("Invalid to address: {}", e))?;

        let email = Message::builder()
            .from(self.from.clone())
            .to(to_addr)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body.to_string())
            .map_err(|e| format!("Failed to build email: {}", e))?;

        self.transport
            .send(&email)
            .map_err(|e| format!("Failed to send email: {}", e))?;

        Ok(())
    }
}

impl EmailSender for SmtpEmailSender {
    fn send_verification(&self, email: &str, code: &str) -> Result<(), String> {
        // Code in the subject: each message is then a distinct thread (mail
        // clients won't collapse them), and it's visible without opening.
        let subject = format!("browserid.me code: {code}");
        let subject = subject.as_str();
        let body = format!(
            "Your verification code is: {}\n\n\
             Enter this code to verify your email address.\n\n\
             If you didn't request this, you can safely ignore this email.",
            code
        );

        self.send_email(email, subject, &body)?;
        tracing::info!(identity = %crate::crypto::log_id(email), "Verification email sent");
        Ok(())
    }

    fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String> {
        let subject = format!("browserid.me password reset code: {code}");
        let subject = subject.as_str();
        let body = format!(
            "Your password reset code is: {}\n\n\
             Enter this code to reset your password.\n\n\
             If you didn't request this, you can safely ignore this email.",
            code
        );

        self.send_email(email, subject, &body)?;
        tracing::info!(identity = %crate::crypto::log_id(email), "Password reset email sent");
        Ok(())
    }

    fn send_password_changed(&self, email: &str) -> Result<(), String> {
        let body = "The password for your browserid.me account was just reset.\n\n\
             Every browser and device signed in to the account was signed out.\n\n\
             If this was you, there is nothing to do. If it was not, someone who can \
             read one of the account's mailboxes did this: secure that mailbox, then \
             reset the password again from the sign-in page.";
        self.send_email(email, "Your browserid.me password was reset", body)?;
        tracing::info!(identity = %crate::crypto::log_id(email), "Password reset notice sent");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: Option<&str>) -> String {
        let from = from_mailbox(name, "noreply@example.com").unwrap();
        let mail = Message::builder()
            .from(from)
            .to("someone@example.com".parse().unwrap())
            .subject("s")
            .body(String::new())
            .unwrap();
        let text = String::from_utf8(mail.formatted()).unwrap();
        text.lines().find(|l| l.starts_with("From:")).unwrap().to_string()
    }

    #[test]
    fn a_sender_name_with_parentheses_or_a_comma_is_accepted_and_never_sent_bare() {
        // The library quotes or encodes such a name (today: an RFC 2047
        // encoded word). Either is fine; bare, it would not be a valid header.
        for name in ["BrowserID (staging)", "Sandmill, Inc."] {
            let h = header(Some(name));
            assert!(h.ends_with("<noreply@example.com>"), "{h}");
            assert!(!h.contains(&format!("{name} <")), "{h}");
        }
        assert_eq!(header(Some("BrowserID")), "From: BrowserID <noreply@example.com>");
    }

    #[test]
    fn no_sender_name_or_a_blank_one_is_the_bare_address() {
        assert_eq!(header(None), "From: noreply@example.com");
        assert_eq!(header(Some("  ")), "From: noreply@example.com");
    }

    #[test]
    fn a_sender_address_that_is_not_one_is_refused_up_front() {
        assert!(from_mailbox(Some("x"), "not an address").is_err());
    }
}
