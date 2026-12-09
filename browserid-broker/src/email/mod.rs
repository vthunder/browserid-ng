//! Email sending abstractions

pub mod console;
pub mod smtp;

pub use console::ConsoleEmailSender;
pub use smtp::{SmtpConfig, SmtpEmailSender};

/// Trait for sending verification emails
pub trait EmailSender: Send + Sync {
    /// Send a verification code to an email address
    fn send_verification(&self, email: &str, code: &str) -> Result<(), String>;

    /// Send a password reset code to an email address
    fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String>;

    /// Tell an address on the account that the account's password was just
    /// reset. Carries no code and no link.
    fn send_password_changed(&self, _email: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Allow using Box<dyn EmailSender> as an EmailSender
impl EmailSender for Box<dyn EmailSender> {
    fn send_verification(&self, email: &str, code: &str) -> Result<(), String> {
        (**self).send_verification(email, code)
    }

    fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String> {
        (**self).send_password_reset(email, code)
    }

    fn send_password_changed(&self, email: &str) -> Result<(), String> {
        (**self).send_password_changed(email)
    }
}

/// Staging: mail the code as production does and print it to the log too, so
/// an automated check can read it while a person testing by hand still gets
/// real mail. Turned on by naming the broker's own domain in
/// [`ALSO_LOG_CODES_ENV`].
pub const ALSO_LOG_CODES_ENV: &str = "EMAIL_ALSO_LOG_CODES_ON";

/// Is the log copy on? The setting must name this broker's domain. Any other
/// value refuses the start: a configuration copied from staging to another
/// deployment then stops it instead of printing that deployment's codes.
pub fn check_also_log_codes(domain: &str, value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(false),
        Some(v) if v.eq_ignore_ascii_case(domain) => Ok(true),
        Some(v) => Err(format!(
            "refusing to start: {ALSO_LOG_CODES_ENV}={v} prints every sign-in code into the log and is for \
             the deployment it names, but BROKER_DOMAIN={domain}"
        )),
    }
}

/// Mails with `mail`, then prints the same code to the log. A send that
/// fails is the failure it would be without the log copy, and prints nothing.
pub struct MailAndLog<S: EmailSender> {
    mail: S,
    log: ConsoleEmailSender,
}

impl<S: EmailSender> MailAndLog<S> {
    pub fn new(mail: S) -> Self {
        Self { mail, log: ConsoleEmailSender::new() }
    }
}

impl<S: EmailSender> EmailSender for MailAndLog<S> {
    fn send_verification(&self, email: &str, code: &str) -> Result<(), String> {
        self.mail.send_verification(email, code)?;
        self.log.send_verification(email, code)
    }

    fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String> {
        self.mail.send_password_reset(email, code)?;
        self.log.send_password_reset(email, code)
    }

    fn send_password_changed(&self, email: &str) -> Result<(), String> {
        self.mail.send_password_changed(email)
    }
}

/// Which sender the broker starts with (audit 2026-11 W7-12).
#[derive(Debug, PartialEq, Eq)]
pub enum SenderChoice {
    Smtp,
    Console,
}

/// Is this a production deployment, as far as the sender choice goes? A
/// `BROKER_DOMAIN` that is not loopback: there the console sender would
/// print every verification and reset code, with the address, into the
/// host's log.
pub fn is_production_domain(domain: &str) -> bool {
    let host = domain.split(':').next().unwrap_or(domain).to_ascii_lowercase();
    !(host == "localhost" || host.starts_with("127.") || host == "[::1]" || host == "::1")
}

/// The offline-DNS test switch ([`browserid_dnssec::OFFLINE_DNS_ENV`]) turns
/// DNSSEC discovery off; it is allowed only on a loopback broker domain.
pub fn check_offline_dns(domain: &str, offline: bool) -> Result<(), String> {
    if offline && is_production_domain(domain) {
        return Err(format!(
            "refusing to start: {}=1 disables DNSSEC discovery and is for tests only, but BROKER_DOMAIN={domain} is not a loopback domain",
            browserid_dnssec::OFFLINE_DNS_ENV
        ));
    }
    Ok(())
}

/// Decide the sender, or refuse to start. SMTP wins when configured.
/// Without it, the console sender is allowed only in dev: a loopback
/// domain, `DISABLE_SMTP` (the e2e/test switch), or an explicit
/// `EMAIL_SENDER=console`. A production domain with none of those is a
/// misconfiguration that must not boot silently.
pub fn choose_sender(
    domain: &str,
    smtp_configured: bool,
    email_sender_env: Option<&str>,
    disable_smtp: bool,
) -> Result<SenderChoice, String> {
    let explicit_console = email_sender_env.map(|v| v.trim().eq_ignore_ascii_case("console")).unwrap_or(false);
    if smtp_configured && !explicit_console {
        return Ok(SenderChoice::Smtp);
    }
    if explicit_console || disable_smtp || !is_production_domain(domain) {
        return Ok(SenderChoice::Console);
    }
    Err(format!(
        "refusing to start: BROKER_DOMAIN={domain} looks like production but SMTP is not configured \
         (SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL). The console sender would print \
         every verification code into the log. Set EMAIL_SENDER=console to allow that on purpose (dev only)."
    ))
}

#[cfg(test)]
mod sender_choice_tests {
    use super::*;

    #[test]
    fn production_without_smtp_refuses_to_start() {
        let r = choose_sender("browserid.me", false, None, false);
        assert!(r.is_err(), "{r:?}");
        assert!(r.unwrap_err().contains("SMTP"));
        assert!(choose_sender("id.example.org:8443", false, None, false).is_err());
    }

    #[test]
    fn smtp_configured_is_used_anywhere() {
        assert_eq!(choose_sender("browserid.me", true, None, false), Ok(SenderChoice::Smtp));
        assert_eq!(choose_sender("localhost:3000", true, None, false), Ok(SenderChoice::Smtp));
    }

    #[test]
    fn console_only_in_dev_or_when_asked_for() {
        assert_eq!(choose_sender("localhost:3000", false, None, false), Ok(SenderChoice::Console));
        assert_eq!(choose_sender("127.0.0.1:3000", false, None, false), Ok(SenderChoice::Console));
        assert_eq!(choose_sender("browserid.me", false, None, true), Ok(SenderChoice::Console));
        assert_eq!(choose_sender("browserid.me", false, Some("console"), false), Ok(SenderChoice::Console));
        assert_eq!(choose_sender("browserid.me", true, Some("console"), false), Ok(SenderChoice::Console));
        assert!(choose_sender("browserid.me", false, Some("smtp"), false).is_err());
    }
}

#[cfg(test)]
mod also_log_codes_tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn the_log_copy_is_on_only_for_the_domain_it_names() {
        assert_eq!(check_also_log_codes("id-staging.dsp.fyi", None), Ok(false));
        assert_eq!(check_also_log_codes("id-staging.dsp.fyi", Some("  ")), Ok(false));
        assert_eq!(check_also_log_codes("id-staging.dsp.fyi", Some("id-staging.dsp.fyi")), Ok(true));
        assert_eq!(check_also_log_codes("id-staging.dsp.fyi", Some("ID-Staging.dsp.fyi ")), Ok(true));
    }

    #[test]
    fn a_setting_copied_to_another_deployment_refuses_the_start() {
        let r = check_also_log_codes("browserid.me", Some("id-staging.dsp.fyi"));
        assert!(r.as_ref().is_err_and(|e| e.contains("refusing to start")), "{r:?}");
        assert!(check_also_log_codes("browserid.me", Some("1")).is_err());
        assert!(check_also_log_codes("browserid.me", Some("true")).is_err());
    }

    struct Recorder {
        sent: Mutex<Vec<String>>,
        fail: bool,
    }
    impl EmailSender for &Recorder {
        fn send_verification(&self, email: &str, code: &str) -> Result<(), String> {
            if self.fail {
                return Err("smtp down".into());
            }
            self.sent.lock().unwrap().push(format!("{email} {code}"));
            Ok(())
        }
        fn send_password_reset(&self, email: &str, code: &str) -> Result<(), String> {
            self.send_verification(email, code)
        }
    }

    #[test]
    fn the_mail_is_still_sent_and_its_failure_is_still_the_failure() {
        let ok = Recorder { sent: Mutex::new(vec![]), fail: false };
        let both = MailAndLog::new(&ok);
        both.send_verification("a@example.com", "123456").unwrap();
        both.send_password_reset("a@example.com", "654321").unwrap();
        assert_eq!(*ok.sent.lock().unwrap(), ["a@example.com 123456", "a@example.com 654321"]);

        let down = Recorder { sent: Mutex::new(vec![]), fail: true };
        assert_eq!(MailAndLog::new(&down).send_verification("a@example.com", "1"), Err("smtp down".into()));
    }
}
