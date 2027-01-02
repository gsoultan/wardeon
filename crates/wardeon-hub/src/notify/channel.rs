// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where alerts are told, and the small file that remembers it.
//!
//! The file holds what is needed to send: a bot's token, a mailbox's
//! password, a webhook's address. Only its owner can read it, and none of
//! them leaves the hub other than to where it belongs. Nor does one follow a
//! channel elsewhere: whoever got hold of a session could otherwise have the
//! password of the mail server sent to a server of theirs.

use std::fmt::Write as _;
use std::io;
use std::path::Path;

use crate::accounts::replace;
use crate::book::{self, Block};
use crate::proto::wardeon::v1 as pb;
use crate::proto::wardeon::v1::channel::To as Given;
use crate::secret::{base64, random, unbase64};

pub use pb::MailSecurity as Security;
pub use pb::Severity;

const FILE: &str = "channels";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-channels 1";

/// The most channels.
pub const MAX_CHANNELS: usize = 20;
/// The most addresses of one that sends mail.
const MAX_ADDRESSES: usize = 20;

const MAX_NAME_CHARS: usize = 60;
const MAX_URL_BYTES: usize = 2048;
const MAX_HOST_BYTES: usize = 253;
const MAX_ADDRESS_BYTES: usize = 254;
const MAX_WORD_BYTES: usize = 256;

/// Which severities there are, by their word in the file.
const SEVERITIES: [(&str, Severity); 5] = [
    ("info", Severity::Info),
    ("low", Severity::Low),
    ("medium", Severity::Medium),
    ("high", Severity::High),
    ("critical", Severity::Critical),
];
const SECURITIES: [(&str, Security); 3] = [
    ("tls", Security::Tls),
    ("starttls", Security::Starttls),
    ("none", Security::None),
];

/// A place where alerts are told.
#[derive(Clone, PartialEq, Eq)]
pub struct Channel {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    /// Only alerts at least this severe.
    pub min: Severity,
    /// No alert at all: it is for reports.
    pub only_reports: bool,
    /// The console's address, without a slash at its end; may be empty.
    pub console: String,
    pub to: To,
}

/// Where that is, with what it takes to get there.
#[derive(Clone, PartialEq, Eq)]
pub enum To {
    Telegram {
        token: String,
        chat: String,
    },
    Email(Mail),
    Webhook {
        url: String,
        /// What messages are signed with, as the receiver has it.
        secret: String,
    },
}

/// A mail server, and whom it is given mail for.
#[derive(Clone, PartialEq, Eq)]
pub struct Mail {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// Empty for none.
    pub user: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
}

/// Never the secrets, so that a log cannot have them.
impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "channel {} ({})", self.id, self.name)
    }
}

/// A new secret for a webhook: 256 random bits, written as the standard has
/// it.
///
/// # Errors
/// If the system gives no random numbers.
fn new_secret() -> Result<String, String> {
    let bytes = random::<32>().map_err(|e| e.to_string())?;
    Ok(format!("whsec_{}", base64(&bytes)))
}

impl Channel {
    /// What was asked for as a channel, with what `old` has that was not said
    /// again. The second is the secret of a webhook if it is new.
    ///
    /// # Errors
    /// If it makes no sense, in words for whoever asked.
    pub fn new(
        id: u64,
        given: pb::Channel,
        old: Option<&Channel>,
    ) -> Result<(Channel, Option<String>), String> {
        let mut fresh = None;
        let to = match given
            .to
            .ok_or("say where to: Telegram, email or a webhook")?
        {
            Given::Telegram(t) => {
                let token = match old.map(|o| &o.to) {
                    Some(To::Telegram { token, .. }) if t.token.is_empty() => token.clone(),
                    _ => t.token.trim().to_owned(),
                };
                To::Telegram {
                    token,
                    chat: t.chat_id.trim().to_owned(),
                }
            }
            Given::Email(m) => To::Email(mail(m, old)?),
            Given::Webhook(w) => {
                let (url, secret) = match old.map(|o| &o.to) {
                    Some(To::Webhook { url, secret })
                        if w.url.is_empty() || w.url.trim() == url =>
                    {
                        (url.clone(), secret.clone())
                    }
                    _ => {
                        let secret = new_secret()?;
                        fresh = Some(secret.clone());
                        (w.url.trim().to_owned(), secret)
                    }
                };
                To::Webhook { url, secret }
            }
        };
        let c = Channel {
            id,
            name: given.name.trim().to_owned(),
            enabled: given.enabled,
            min: match given.min_severity {
                Severity::Unspecified => Severity::Info,
                s => s,
            },
            only_reports: given.only_reports,
            console: given.console_url.trim().trim_end_matches('/').to_owned(),
            to,
        };
        c.check()?;
        Ok((c, fresh))
    }

    /// Whether it can be used and written to the file.
    fn check(&self) -> Result<(), String> {
        let chars = self.name.chars().count();
        if chars == 0 || chars > MAX_NAME_CHARS || self.name.chars().any(char::is_control) {
            return Err(format!("a name is 1 to {MAX_NAME_CHARS} characters"));
        }
        if !self.console.is_empty()
            && (origin(&self.console).is_none() || self.console.contains('?'))
        {
            return Err("the address of the console is like https://wardeon.example.com".into());
        }
        match &self.to {
            To::Telegram { token, chat } => check_telegram(token, chat),
            To::Email(m) => m.check(),
            To::Webhook { url, .. } => origin(url).map(drop).ok_or_else(|| {
                "the address of a webhook begins with https:// or http://, and has no name or \
                 password in it"
                    .into()
            }),
        }
    }

    /// What the console is told of it: no secret.
    pub fn told(&self) -> pb::Channel {
        pb::Channel {
            id: self.id,
            name: self.name.clone(),
            enabled: self.enabled,
            min_severity: self.min,
            only_reports: self.only_reports,
            console_url: self.console.clone(),
            to: Some(match &self.to {
                To::Telegram { chat, .. } => Given::Telegram(pb::TelegramChannel {
                    token: String::new(),
                    chat_id: chat.clone(),
                }),
                To::Email(m) => Given::Email(pb::EmailChannel {
                    host: m.host.clone(),
                    port: m.port.into(),
                    security: m.security,
                    user: m.user.clone(),
                    password: String::new(),
                    from: m.from.clone(),
                    to: m.to.clone(),
                }),
                To::Webhook { url, .. } => Given::Webhook(pb::WebhookChannel {
                    url: String::new(),
                    origin: origin(url).unwrap_or_default().to_owned(),
                }),
            }),
        }
    }

    /// Whether it is told of alerts.
    pub fn tells(&self) -> bool {
        self.enabled && !self.only_reports
    }

    /// Whether alerts for it end up where they do for `other`.
    pub fn leads_where(&self, other: &Channel) -> bool {
        match (&self.to, &other.to) {
            (To::Telegram { chat: a, .. }, To::Telegram { chat: b, .. }) => a == b,
            (To::Email(a), To::Email(b)) => a.to == b.to,
            (To::Webhook { url: a, .. }, To::Webhook { url: b, .. }) => a == b,
            _ => false,
        }
    }

    /// `text` without the secrets it may have: a server may say what it was
    /// told.
    pub fn without_secrets(&self, text: &str) -> String {
        let secrets = match &self.to {
            To::Telegram { token, .. } => [token.as_str(), ""],
            To::Email(m) => [m.password.as_str(), ""],
            To::Webhook { url, secret } => [url.as_str(), secret.as_str()],
        };
        let mut text = text.to_owned();
        for s in secrets.iter().filter(|s| !s.is_empty()) {
            text = text.replace(s, "…");
        }
        text
    }

    /// Its lines in the file.
    fn write(&self, out: &mut String) {
        let yes = if self.enabled { "yes" } else { "no" };
        let (id, name) = (self.id, &self.name);
        let _ = writeln!(out, "channel {id}\nname {name}\nenabled {yes}");
        // An earlier version, which cannot send reports, leaves such a channel
        // alone rather than send alerts through it.
        let only = if self.only_reports {
            "only-reports "
        } else {
            ""
        };
        let _ = writeln!(out, "severity {only}{}", word(&SEVERITIES, self.min));
        let _ = writeln!(out, "console {}", self.console);
        let _ = match &self.to {
            To::Telegram { token, chat } => writeln!(out, "telegram {token}\nchat {chat}"),
            To::Webhook { url, secret } => writeln!(out, "webhook {url}\nsecret {secret}"),
            To::Email(m) => {
                let security = word(&SECURITIES, m.security);
                let _ = writeln!(out, "email {}\nport {}\ntls {security}", m.host, m.port);
                let _ = writeln!(out, "user {}\npassword {}", m.user, m.password);
                let _ = writeln!(out, "from {}", m.from);
                for a in &m.to {
                    let _ = writeln!(out, "to {a}");
                }
                Ok(())
            }
        };
    }

    /// The channel these lines are about.
    fn read(block: &Block<'_>) -> Option<Channel> {
        let get = |key: &str| block.get(key);
        let own = |key: &str| get(key).map(str::to_owned);
        let to = if let Some(token) = own("telegram") {
            To::Telegram {
                token,
                chat: own("chat")?,
            }
        } else if let Some(host) = own("email") {
            To::Email(Mail {
                host,
                port: get("port")?.parse().ok()?,
                security: value(&SECURITIES, get("tls")?)?,
                user: own("user")?,
                password: own("password")?,
                from: own("from")?,
                to: block
                    .lines
                    .iter()
                    .filter(|(k, _)| *k == "to")
                    .map(|(_, v)| (*v).to_owned())
                    .collect(),
            })
        } else {
            To::Webhook {
                url: own("webhook")?,
                secret: own("secret").filter(|s| key(s).is_some())?,
            }
        };
        let severity = get("severity")?;
        let only = severity.strip_prefix("only-reports ");
        let c = Channel {
            id: block.id?,
            name: own("name")?,
            enabled: get("enabled")? == "yes",
            min: value(&SEVERITIES, only.unwrap_or(severity))?,
            only_reports: only.is_some(),
            console: own("console")?,
            to,
        };
        c.check().ok().map(|()| c)
    }
}

fn word<T: PartialEq>(words: &[(&'static str, T)], of: T) -> &'static str {
    let found = words.iter().find(|(_, v)| *v == of);
    found.map_or("", |(w, _)| w)
}

fn value<T: Copy>(words: &[(&str, T)], of: &str) -> Option<T> {
    words.iter().find(|(w, _)| *w == of).map(|(_, v)| *v)
}

/// What is asked for as a mailbox, with the password `old` has for the same.
fn mail(m: pb::EmailChannel, old: Option<&Channel>) -> Result<Mail, String> {
    let port = u16::try_from(m.port).ok().filter(|p| *p != 0);
    let mut new = Mail {
        host: m.host.trim().to_owned(),
        port: port.ok_or("the port of a mail server is a number up to 65535")?,
        security: match m.security {
            Security::Unspecified => return Err("say whether the mail server has TLS".into()),
            s => s,
        },
        user: m.user.trim().to_owned(),
        password: m.password,
        from: m.from.trim().to_owned(),
        to: m.to.iter().map(|a| a.trim().to_owned()).collect(),
    };
    if new.user.is_empty() {
        if !new.password.is_empty() {
            return Err("there is a password and no name to sign in with".into());
        }
    } else if new.password.is_empty() {
        let kept = match old.map(|o| &o.to) {
            Some(To::Email(o)) => (o.host == new.host
                && o.port == new.port
                && o.security == new.security
                && o.user == new.user)
                .then(|| o.password.clone()),
            _ => None,
        };
        new.password = kept.ok_or(
            "give the password too: the one there is belongs to the same name on the same server",
        )?;
    }
    Ok(new)
}

impl Mail {
    fn check(&self) -> Result<(), String> {
        let word = |s: &str| s.len() <= MAX_WORD_BYTES && !s.chars().any(char::is_control);
        if !is_host(&self.host) {
            return Err("the mail server is a name such as smtp.example.com".into());
        }
        if !word(&self.user) || !word(&self.password) {
            return Err(format!(
                "a name and a password are at most {MAX_WORD_BYTES} bytes, without line breaks"
            ));
        }
        if self.security == Security::None && !self.user.is_empty() {
            return Err("without TLS everybody on the way could read the password".into());
        }
        if self.to.is_empty() || self.to.len() > MAX_ADDRESSES {
            return Err(format!("give 1 to {MAX_ADDRESSES} addresses to send to"));
        }
        let odd = std::iter::once(&self.from)
            .chain(&self.to)
            .find(|a| !is_address(a));
        match odd {
            Some(a) if a.is_empty() => Err("an address is missing".into()),
            Some(a) => Err(format!("{a:?} is not an address such as name@example.com")),
            None => Ok(()),
        }
    }
}

/// Whether `token` can be a bot's and `chat` where it writes to.
pub fn check_telegram(token: &str, chat: &str) -> Result<(), String> {
    check_token(token)?;
    let number = chat.strip_prefix('-').unwrap_or(chat);
    let name = chat.strip_prefix('@').unwrap_or_default();
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let is = |s: &str, ok: &dyn Fn(u8) -> bool| (1..=64).contains(&s.len()) && s.bytes().all(ok);
    if is(number, &|b| b.is_ascii_digit()) || is(name, &ok) {
        return Ok(());
    }
    Err("a chat is a number such as -1001234567890, or a public one's name such as @alerts".into())
}

/// Whether `token` can be a bot's: it becomes a part of an address.
pub fn check_token(token: &str) -> Result<(), String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"_-".contains(&b);
    let is = |(bot, key): (&str, &str)| {
        !bot.is_empty()
            && bot.bytes().all(|b| b.is_ascii_digit())
            && !key.is_empty()
            && key.bytes().all(ok)
    };
    if token.len() <= MAX_WORD_BYTES && token.split_once(':').is_some_and(is) {
        return Ok(());
    }
    Err("a bot's token is like 123456:ABC-DEF; @BotFather shows it".into())
}

fn is_host(host: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".-".contains(&b);
    let name = (1..=MAX_HOST_BYTES).contains(&host.len()) && host.bytes().all(ok);
    name || host.parse::<std::net::IpAddr>().is_ok()
}

/// Whether mail can be sent there. Letters outside ASCII are not taken: few
/// servers do.
fn is_address(a: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b);
    a.len() <= MAX_ADDRESS_BYTES
        && a.split_once('@')
            .is_some_and(|(n, h)| !n.is_empty() && n.bytes().all(ok) && is_host(h))
}

/// The start of an address on the web, up to its path; `None` if it is not
/// one.
pub fn origin(url: &str) -> Option<&str> {
    if url.len() > MAX_URL_BYTES || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('#')
    {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b);
    let host = rest.get(..end)?;
    if host.is_empty() || host.starts_with(':') || !host.bytes().all(ok) {
        return None;
    }
    url.get(..url.len() - rest.len() + end)
}

/// The key a webhook's secret stands for.
pub fn key(secret: &str) -> Option<Vec<u8>> {
    let key = unbase64(secret.strip_prefix("whsec_")?)?;
    (24..=64).contains(&key.len()).then_some(key)
}

/// What the file says.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Book {
    pub channels: Vec<Channel>,
    /// Lines of channels this version cannot read, as after going back to an
    /// earlier one. They are written back as they are.
    unread: Vec<String>,
}

impl Book {
    /// Reads the file in `dir`; no file is no channels.
    ///
    /// # Errors
    /// If it is there and cannot be read or is something else.
    pub fn open(dir: &Path) -> io::Result<Book> {
        book::open(dir, FILE, HEAD, Book::parse)
    }

    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "channel")? {
            match Channel::read(&block) {
                Some(c) => book.channels.push(c),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        self.channels.iter().for_each(|c| c.write(&mut s));
        s.extend(self.unread.iter().map(String::as_str));
        s
    }

    /// Writes the file. Waits for the disk.
    ///
    /// # Errors
    /// If it cannot be written. Then it is as it was.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        replace(dir, FILE, &self.text())
    }

    /// How many channels this version cannot read.
    pub fn unread(&self) -> usize {
        self.unread.len()
    }

    /// The channel with this number.
    pub fn get(&self, id: u64) -> Option<&Channel> {
        self.channels.iter().find(|c| c.id == id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use kinetio_http::protobuf::Message as _;

    use super::*;
    use crate::testing::Dir;

    const TOKEN: &str = "123456:AAH-secret_token";
    const HOOK: &str = "https://hooks.example.com/services/T0/secret-path?k=v";

    fn given(to: Given) -> pb::Channel {
        pb::Channel {
            name: " On call ".into(),
            enabled: true,
            min_severity: Severity::High,
            console_url: "https://wardeon.example.com/".into(),
            to: Some(to),
            ..pb::Channel::default()
        }
    }

    fn telegram() -> pb::TelegramChannel {
        pb::TelegramChannel {
            token: TOKEN.into(),
            chat_id: "-1001234567890".into(),
        }
    }

    fn email() -> pb::EmailChannel {
        pb::EmailChannel {
            host: "smtp.example.com".into(),
            port: 587,
            security: Security::Starttls,
            user: "alerts@example.com".into(),
            password: " secret password ".into(),
            from: "alerts@example.com".into(),
            to: vec!["a@example.com".into(), "b@example.com".into()],
        }
    }

    fn webhook(url: &str) -> pb::WebhookChannel {
        pb::WebhookChannel {
            url: url.into(),
            ..pb::WebhookChannel::default()
        }
    }

    fn new(to: Given, old: Option<&Channel>) -> Result<(Channel, Option<String>), String> {
        Channel::new(7, given(to), old)
    }

    fn all() -> Vec<Channel> {
        let of = [
            Given::Telegram(telegram()),
            Given::Email(email()),
            Given::Webhook(webhook(HOOK)),
        ];
        let made = (1..)
            .zip(of)
            .map(|(id, to)| Channel::new(id, given(to), None));
        made.map(|c| c.unwrap().0).collect()
    }

    fn signs_with(c: &Channel) -> Option<&String> {
        match &c.to {
            To::Webhook { secret, .. } => Some(secret),
            _ => None,
        }
    }

    #[test]
    fn channels_are_read_as_they_were_written_and_by_their_owner_only() {
        let dir = Dir::new();
        assert!(Book::open(dir.path()).unwrap() == Book::default());
        let book = Book {
            channels: all(),
            unread: Vec::new(),
        };
        book.save(dir.path()).unwrap();
        assert!(Book::open(dir.path()).unwrap() == book);
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        let first = book.channels.first().unwrap();
        assert_eq!(first.name, "On call");
        assert_eq!(first.console, "https://wardeon.example.com");
    }

    #[test]
    fn one_for_reports_alone_is_left_alone_by_a_hub_that_has_none() {
        let dir = Dir::new();
        let mut channels = all();
        let c = channels.first_mut().unwrap();
        (c.only_reports, c.min) = (true, Severity::Critical);
        assert!(!c.tells());
        let id = c.id;
        let book = Book {
            channels,
            unread: Vec::new(),
        };
        book.save(dir.path()).unwrap();
        assert!(Book::open(dir.path()).unwrap() == book);
        // What an earlier version reads here is no severity it knows, so it
        // keeps the block and sends no alert through it.
        let text = book.text();
        let (_, line) = text.split_once("\nseverity ").unwrap();
        let line = line.lines().next().unwrap();
        assert_eq!(line, "only-reports critical");
        assert!(SEVERITIES.iter().all(|(name, _)| *name != line));
        let given = pb::Channel {
            only_reports: true,
            ..given(Given::Telegram(telegram()))
        };
        assert!(Channel::new(id, given, None).unwrap().0.only_reports);
    }

    #[test]
    fn what_this_version_cannot_read_is_kept_as_it_is() {
        let dir = Dir::new();
        let later = "channel 9\nname Pager\nenabled yes\nseverity high\nconsole \npager abc\n";
        let odd =
            "channel 10\nname Odd\nenabled yes\nseverity dire\nconsole \ntelegram 1:a\nchat 1\n";
        let mut book = Book {
            channels: all(),
            unread: Vec::new(),
        };
        let text = book
            .text()
            .replace("channel 2\n", &format!("{later}{odd}channel 2\n"));
        std::fs::write(dir.path().join(FILE), &text).unwrap();
        let read = Book::open(dir.path()).unwrap();
        assert!(read.channels == book.channels);
        assert_eq!(read.unread(), 2);
        read.save(dir.path()).unwrap();
        book.unread = vec![later.to_owned(), odd.to_owned()];
        assert!(Book::open(dir.path()).unwrap() == book);
        // Something else altogether is not taken for no channels.
        for text in ["", "wardeon-channels 2\n", "hello"] {
            std::fs::write(dir.path().join(FILE), text).unwrap();
            let e = Book::open(dir.path()).err().map(|e| e.to_string());
            assert!(e.is_some_and(|e| e.contains("channels")), "{text:?}");
        }
    }

    #[test]
    fn no_secret_is_told() {
        for c in all() {
            let told = c.told().encode_to_vec();
            let told = String::from_utf8_lossy(&told);
            assert!(
                !told.contains("secret") && !told.contains("whsec_"),
                "{told}"
            );
            assert!(!format!("{c:?}").contains("secret"));
            let what = format!("no: {TOKEN}, {HOOK}, [ secret password ]");
            let left = c.without_secrets(&what);
            assert_eq!(what.matches("secret").count(), 3);
            assert_eq!(left.matches("secret").count(), 2, "{left}");
        }
        let c = all().pop().unwrap();
        let secret = signs_with(&c).unwrap();
        assert_eq!(c.without_secrets(&format!("<{secret}>")), "<…>");
        let told = c.told().to;
        let origin = "https://hooks.example.com".to_owned();
        assert!(matches!(told, Some(Given::Webhook(w)) if w.origin == origin && w.url.is_empty()));
    }

    #[test]
    fn a_secret_stays_with_what_it_opens() {
        let all: [Channel; 3] = all().try_into().unwrap();
        let [t, m, w] = &all;
        // Telegram's token goes to Telegram whatever the chat.
        let other = pb::TelegramChannel {
            token: String::new(),
            chat_id: "@other".into(),
        };
        let c = new(Given::Telegram(other.clone()), Some(t)).unwrap().0;
        assert!(
            matches!(&c.to, To::Telegram { token, chat } if token == TOKEN && chat == "@other")
        );
        assert!(new(Given::Telegram(other.clone()), None).is_err());
        assert!(new(Given::Telegram(other), Some(m)).is_err());

        let same = pb::EmailChannel {
            password: String::new(),
            from: "other@example.com".into(),
            to: vec!["c@example.com".into()],
            ..email()
        };
        let c = new(Given::Email(same.clone()), Some(m)).unwrap().0;
        assert!(matches!(&c.to, To::Email(m) if m.password == " secret password "));
        let elsewhere = [
            pb::EmailChannel {
                host: "smtp.evil.example".into(),
                ..same.clone()
            },
            pb::EmailChannel {
                port: 25,
                ..same.clone()
            },
            pb::EmailChannel {
                security: Security::Tls,
                ..same.clone()
            },
            pb::EmailChannel {
                user: "other".into(),
                ..same.clone()
            },
        ];
        for m2 in elsewhere {
            let e = new(Given::Email(m2), Some(m)).err();
            assert!(e.is_some_and(|e| e.contains("give the password too")));
        }
        assert!(new(Given::Email(same), Some(t)).is_err());

        // A webhook's address is kept, and with it its key; another gets
        // another.
        let secret = signs_with(w).unwrap();
        for url in ["", HOOK] {
            let (c, fresh) = new(Given::Webhook(webhook(url)), Some(w)).unwrap();
            assert!(c.to == w.to && fresh.is_none(), "{url}");
        }
        let (c, fresh) = new(Given::Webhook(webhook("https://b.example/")), Some(w)).unwrap();
        let fresh = fresh.unwrap();
        assert!(
            &fresh != secret && matches!(&c.to, To::Webhook { secret, .. } if *secret == fresh)
        );
        assert_eq!(key(&fresh).map(|k| k.len()), Some(32));
        assert!(new(Given::Webhook(webhook("")), None).is_err());
    }

    #[test]
    fn what_makes_no_sense_is_refused_in_words() {
        let bad = |c: pb::Channel, why: &str| {
            let e = Channel::new(1, c, None).err().unwrap_or_default();
            assert!(e.contains(why), "{why}: {e:?}");
        };
        let t = |token: &str, chat: &str| {
            given(Given::Telegram(pb::TelegramChannel {
                token: token.into(),
                chat_id: chat.into(),
            }))
        };
        let long = "n".repeat(61);
        for name in ["", "  ", "a\nb", long.as_str()] {
            let c = pb::Channel {
                name: name.into(),
                ..t(TOKEN, "1")
            };
            bad(c, "a name is");
        }
        for console_url in [
            "wardeon.example.com",
            "https://a b",
            "https://a/?x",
            "javascript:x",
        ] {
            let c = pb::Channel {
                console_url: console_url.into(),
                ..t(TOKEN, "1")
            };
            bad(c, "address of the console");
        }
        bad(
            pb::Channel {
                to: None,
                ..t("", "")
            },
            "say where to",
        );
        for token in [
            "", "123456", ":a", "1:", "x:a", "1:a/../b", "1:a b", "1:a\nb", "1:ä",
        ] {
            bad(t(token, "1"), "a bot's token");
        }
        for chat in ["", "alerts", "@", "-", "1 2", "@a/b", "--1", "1\n2"] {
            bad(t(TOKEN, chat), "a chat is");
        }
        let hooks = [
            "",
            "hooks.example.com",
            "ftp://a",
            "https://",
            "https:///x",
            "https://:80",
            "https://name:password@a",
            "https://a/#x",
            "https://a/b c",
            "https://a/\nb",
            "https://ä",
        ];
        for url in hooks {
            bad(given(Given::Webhook(webhook(url))), "address of a webhook");
        }
        let m = |change: &dyn Fn(&mut pb::EmailChannel)| {
            let mut m = email();
            change(&mut m);
            given(Given::Email(m))
        };
        for host in ["", "a b", "smtp.example.com:465", "https://a", "a\nb"] {
            bad(m(&|m| m.host = host.into()), "the mail server is");
        }
        for port in [0, 65_536] {
            bad(m(&|m| m.port = port), "the port");
        }
        bad(m(&|m| m.security = Security::Unspecified), "TLS");
        bad(m(&|m| m.security = Security::None), "read the password");
        bad(m(&|m| m.user.clear()), "no name to sign in");
        bad(m(&|m| m.password.clear()), "give the password");
        bad(m(&|m| m.password = "a\nto x@y".into()), "line breaks");
        bad(m(&|m| m.to.clear()), "1 to 20");
        bad(m(&|m| m.to = vec!["a@b".into(); 21]), "1 to 20");
        bad(m(&|m| m.from.clear()), "missing");
        for a in [
            "a",
            "@b",
            "a@",
            "a b@c",
            "a@b\r\nBcc: x@y",
            "<a@b>",
            "a@b,c@d",
            "ä@b",
        ] {
            bad(m(&|m| m.to = vec![a.into()]), "not an address");
            bad(m(&|m| m.from = a.into()), "not an address");
        }
    }

    #[test]
    fn the_start_of_an_address_is_told_and_no_more() {
        for (url, want) in [
            ("https://a.example/x/y?z", "https://a.example"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("https://[::1]:8443/x", "https://[::1]:8443"),
            ("https://a.example?key=1", "https://a.example"),
        ] {
            assert_eq!(origin(url), Some(want));
        }
        assert_eq!(
            origin(&format!("https://a/{}", "x".repeat(MAX_URL_BYTES))),
            None
        );
    }
}
