// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Handing a message over: to Telegram, to a mail server, to a webhook.
//!
//! Everything here waits for somebody else's server, for a bounded time, and
//! is for a thread that may. A server's answer is somebody else's text: what
//! is told of it is short, and without the secrets it was given.

use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use kinetio_http::client::{Client, ClientError, ClientResponse};
use kinetio_http::json::{ObjectWriter, Value, from_slice};
use mailo_mime::{Email, Renderer};
use mailo_smtp::{Client as Smtp, Config, Credentials, Envelope, Security as Tls, Timeouts};

use super::channel::{Channel, Mail, Security, To, key, origin};
use super::message::{self, Say};
use crate::alerts::News;
use crate::proto::wardeon::v1::TelegramChat;
use crate::secret::base64;
use crate::{outside, state};

/// How long one request may take. The standard for webhooks says 15 to 30
/// seconds.
const REQUEST: Duration = Duration::from_secs(20);
/// How long a mail may take in all, and its steps.
const MAIL: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_secs(20);
/// How long a program is sent alerts before the hub makes a note of how far
/// it came.
const TURN: Duration = Duration::from_secs(30);

/// The most of an answer that is read. Chats come in messages of up to 4096
/// characters, a hundred at a time.
const ANSWER_BYTES: usize = 4 << 20;
/// The most of it that is told.
const WHY_CHARS: usize = 300;
/// The most chats listed.
const MAX_CHATS: usize = 50;

/// Why something was not taken.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Failed {
    pub why: String,
    /// How long the server wants to be left alone.
    pub wait: Option<Duration>,
    /// The number a chat has now: Telegram gives a group another one when it
    /// grows.
    pub moved: Option<String>,
}

impl Failed {
    pub fn new(why: impl Into<String>) -> Failed {
        Failed {
            why: why.into(),
            ..Failed::default()
        }
    }
}

/// What came of handing alerts over.
#[derive(Debug, Default)]
pub struct Handed {
    /// The number of the last alert that was taken; 0 if none was.
    pub last: u64,
    /// Said by the server though it took them.
    pub but: String,
    pub failed: Option<Failed>,
}

/// Says `what` through `c`.
///
/// # Errors
/// If it was not taken.
pub fn say(telegram: &str, c: &Channel, what: &Say<'_>) -> Result<String, Failed> {
    let now = state::now();
    let done = outside::on_a_runtime(async {
        match &c.to {
            To::Telegram { token, chat } => {
                let text = message::chat(c, what, now);
                tell_chat(telegram, token, chat, &text)
                    .await
                    .map(|()| String::new())
            }
            To::Email(m) => {
                let (letter, page) = (message::letter(c, what), message::letter_page(c, what));
                kinetio::time::timeout(MAIL, send_mail(m, &letter, page.as_deref()))
                    .await
                    .unwrap_or_else(|_| Err(Failed::new("the mail server took too long")))
            }
            To::Webhook { url, secret } => {
                let client = client()?;
                let id = match what {
                    Say::Report(e) => format!("report_{}_{}", e.id, e.until),
                    _ => format!("note_{now}"),
                };
                let body = message::payload_about(c, what, now);
                call_hook(&client, url, secret, &id, body)
                    .await
                    .map(|()| String::new())
            }
        }
    });
    let done = done.unwrap_or_else(|e| Err(Failed::new(e.to_string())));
    done.map_err(|f| told(c, f)).map(|but| short(c, &but))
}

/// Tells of `news` through `c`: a person of all in one message, a program of
/// one after the other until one is not taken or it takes long.
pub fn alerts(telegram: &str, c: &Channel, news: &News) -> Handed {
    let To::Webhook { url, secret } = &c.to else {
        return match say(telegram, c, &Say::Alerts(news)) {
            Ok(but) => Handed {
                last: news.last,
                but,
                failed: None,
            },
            Err(f) => Handed {
                failed: Some(f),
                ..Handed::default()
            },
        };
    };
    let mut handed = Handed::default();
    let begun = Instant::now();
    let done = outside::on_a_runtime(async {
        let client = client()?;
        for a in &news.alerts {
            let id = format!("alert_{}", a.id);
            call_hook(&client, url, secret, &id, message::payload_of(c, a)).await?;
            handed.last = a.id;
            if begun.elapsed() > TURN {
                break;
            }
        }
        Ok(())
    });
    let done = done.unwrap_or_else(|e| Err(Failed::new(e.to_string())));
    handed.failed = done.err().map(|f| told(c, f));
    handed
}

/// `f` as it may be told.
fn told(c: &Channel, f: Failed) -> Failed {
    Failed {
        why: short(c, &f.why),
        ..f
    }
}

fn short(c: &Channel, text: &str) -> String {
    let text = c.without_secrets(text);
    let plain = text.chars().map(|c| if c.is_control() { ' ' } else { c });
    let plain: String = plain.take(WHY_CHARS).collect();
    plain.trim().to_owned()
}

fn client() -> Result<Client, Failed> {
    outside::client(REQUEST, ANSWER_BYTES).map_err(Failed::new)
}

/// How long the server of `res` wants to be left alone, in the header for
/// that. A date there is not read.
fn asked(res: &ClientResponse) -> Option<Duration> {
    let secs = res.header("retry-after")?.trim().parse().ok()?;
    Some(Duration::from_secs(secs))
}

/// Posts an alert as standardwebhooks.com says. The same `id` always means
/// the same alert, so that a receiver that gets one twice can tell.
async fn call_hook(
    client: &Client,
    url: &str,
    secret: &str,
    id: &str,
    body: Vec<u8>,
) -> Result<(), Failed> {
    let at = (state::now() / 1_000_000_000).to_string();
    let signature = sign(secret, id, &at, &body);
    let sent = client
        .post(url)
        .header("content-type", "application/json")
        .header("user-agent", &outside::agent())
        .header("webhook-id", id)
        .header("webhook-timestamp", &at)
        .header("webhook-signature", &signature)
        .body(body)
        .send()
        .await;
    let who = format!("the server at {}", origin(url).unwrap_or_default());
    let res = sent.map_err(|e| Failed::new(format!("{who}: {e}")))?;
    let status = res.status().as_u16();
    match status {
        200..=299 => Ok(()),
        300..=399 => Err(Failed::new(format!(
            "{who} sends on to another address (status {status}); give that one instead"
        ))),
        410 => Err(Failed::new(format!(
            "{who} wants no more of these (status 410)"
        ))),
        _ => Err(Failed {
            wait: asked(&res),
            ..Failed::new(format!("{who} answered with status {status}"))
        }),
    }
}

fn sign(secret: &str, id: &str, at: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key(secret).unwrap_or_default());
    let mut signed = hmac::Context::with_key(&key);
    for part in [id.as_bytes(), b".", at.as_bytes(), b".", body] {
        signed.update(part);
    }
    format!("v1,{}", base64(signed.sign().as_ref()))
}

/// Calls `method` of Telegram's bot API at `base`, and gives its result.
async fn ask_telegram(
    base: &str,
    token: &str,
    method: &str,
    body: Vec<u8>,
) -> Result<Value, Failed> {
    let away = |e: ClientError| Failed::new(format!("Telegram: {e}"));
    let res = client()?
        .post(&format!("{base}/bot{token}/{method}"))
        .header("content-type", "application/json")
        .header("user-agent", &outside::agent())
        .body(body)
        .send()
        .await
        .map_err(away)?;
    let status = res.status().as_u16();
    let answer: Value = from_slice(res.body()).map_err(|_| Failed {
        wait: asked(&res),
        ..Failed::new(format!("Telegram answered with status {status}"))
    })?;
    if status == 200
        && let Some(result) = answer.get("result")
    {
        return Ok(result.clone());
    }
    let said = answer.get("description").and_then(Value::as_str);
    let said = said.unwrap_or("it does not say why");
    let more = answer.get("parameters");
    let number = |name| match more?.get(name)? {
        Value::Number(n) => n.as_i64(),
        _ => None,
    };
    let hint = match status {
        401 | 404 => ": it does not know this token; @BotFather shows the right one",
        403 => ": the bot was blocked there or removed from it",
        409 => ": another program reads what this bot is sent; type the chat's number instead",
        _ => "",
    };
    Err(Failed {
        why: format!("Telegram says {said:?}{hint}"),
        wait: number("retry_after")
            .and_then(|s| u64::try_from(s).ok())
            .map(Duration::from_secs)
            .or_else(|| asked(&res)),
        moved: number("migrate_to_chat_id").map(|n| n.to_string()),
    })
}

async fn tell_chat(base: &str, token: &str, chat: &str, text: &str) -> Result<(), Failed> {
    let mut body = Vec::new();
    let mut o = ObjectWriter::new(&mut body);
    o.field("chat_id", chat);
    o.field("text", text);
    o.field("parse_mode", "HTML");
    o.field("link_preview_options", &NoPreview);
    o.end();
    let sent = ask_telegram(base, token, "sendMessage", body).await;
    // Only a small group moves, and once, to such a number.
    let small = !chat.starts_with("-100");
    sent.map(drop).map_err(|f| Failed {
        moved: f.moved.filter(|to| small && to.starts_with("-100")),
        ..f
    })
}

/// The page behind a link is not fetched for a picture of it.
struct NoPreview;

impl kinetio_http::json::ToJson for NoPreview {
    fn write_json(&self, out: &mut Vec<u8>) {
        let mut o = ObjectWriter::new(out);
        o.field("is_disabled", &true);
        o.end();
    }
}

/// The chats where the bot with `token` was written to or added in the last
/// day. It takes nothing away from another program that reads them.
///
/// # Errors
/// If Telegram does not say.
pub fn chats(base: &str, token: &str) -> Result<Vec<TelegramChat>, Failed> {
    let hide = |f: Failed| Failed {
        why: f.why.replace(token, "…"),
        ..f
    };
    let asked = outside::on_a_runtime(ask_telegram(base, token, "getUpdates", b"{}".to_vec()));
    let result = asked
        .unwrap_or_else(|e| Err(Failed::new(e.to_string())))
        .map_err(hide)?;
    let mut chats: Vec<TelegramChat> = Vec::new();
    // The latest first.
    for u in result.as_array().unwrap_or_default().iter().rev() {
        let kinds = [
            "message",
            "channel_post",
            "my_chat_member",
            "edited_message",
        ];
        let chat = kinds.iter().find_map(|k| u.get(k)?.get("chat"));
        if let Some(chat) = chat.and_then(chat_of)
            && !chats.iter().any(|c| c.id == chat.id)
            && chats.len() < MAX_CHATS
        {
            chats.push(chat);
        }
    }
    Ok(chats)
}

fn chat_of(chat: &Value) -> Option<TelegramChat> {
    let Value::Number(id) = chat.get("id")? else {
        return None;
    };
    let text = |name| chat.get(name).and_then(Value::as_str);
    let names = [text("first_name"), text("last_name")];
    let person: Vec<_> = names.into_iter().flatten().collect();
    let title = text("title").map_or_else(|| person.join(" "), str::to_owned);
    Some(TelegramChat {
        id: id.as_i64()?.to_string(),
        title: title.chars().take(WHY_CHARS).collect(),
    })
}

/// Sends a mail with this subject and text, and with markup if `page` is
/// given, and gives what the server said of
/// those it did not take it for, if it took it for others.
async fn send_mail(
    m: &Mail,
    (subject, text): &(String, String),
    page: Option<&str>,
) -> Result<String, Failed> {
    let mut config = Config::new(m.host.as_str(), m.port);
    config.security = match m.security {
        Security::Tls => Tls::Implicit,
        // It must be offered: nothing is sent without.
        Security::Starttls => Tls::StartTls,
        Security::None | Security::Unspecified => Tls::None,
    };
    config.timeouts = Timeouts {
        connect: STEP,
        command: STEP,
        data: STEP,
    };
    config.hello_name = own_name();
    config.credentials = (!m.user.is_empty()).then(|| Credentials::Password {
        user: m.user.clone(),
        pass: m.password.clone(),
    });
    let to: Vec<&str> = m.to.iter().map(String::as_str).collect();
    // As lines end in a mail.
    let text = text.replace('\n', "\r\n");
    let mut renderer = Renderer::new();
    let letter = renderer
        .render(&Email {
            from: &format!("Wardeon <{}>", m.from),
            to: &to,
            subject,
            text: text.as_bytes(),
            html: page.unwrap_or_default().as_bytes(),
            // So that nothing answers it, such as a note of an absence.
            headers: &[("Auto-Submitted", "auto-generated")],
            ..Email::default()
        })
        .map_err(|e| Failed::new(format!("the mail cannot be written: {e}")))?;
    let odd = |e: mailo_smtp::Error| Failed::new(format!("the mail server {}: {e}", m.host));
    let mut client = Smtp::connect(&config).await.map_err(odd)?;
    let envelope = Envelope {
        from: &m.from,
        to: &to,
    };
    let sent = client.send(&envelope, letter).await.map_err(odd)?;
    // It was taken; how the server says goodbye does not matter.
    let _ = client.quit().await;
    let not = sent.rejected.iter();
    let not = not.map(|r| format!("not taken for {}: {} {}", r.recipient, r.code, r.text));
    Ok(not.collect::<Vec<_>>().join("; "))
}

/// The name of this host, as a mail server is greeted.
fn own_name() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name = name.trim();
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".-".contains(&b);
    if name.is_empty() || !name.bytes().all(ok) {
        return "localhost".to_owned();
    }
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of the standard's own libraries.
    #[test]
    fn a_webhook_is_signed_as_its_receiver_checks_it() {
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let (id, at) = ("msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330");
        assert_eq!(
            sign(secret, id, at, br#"{"test": 2432232314}"#),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
    }
}
