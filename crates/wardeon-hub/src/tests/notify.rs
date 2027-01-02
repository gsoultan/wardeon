// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Alerts as those who are told of them get them. The test stands in for
//! Telegram, for a mail server and for a webhook.

use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::sync::{Mutex, mpsc};

use aws_lc_rs::hmac;
use kinetio_http::json::{Value, from_slice};

use super::*;
use crate::notify::channel::{MAX_CHANNELS, key as key_of};
use crate::proto::wardeon::v1::channel::To;
use crate::secret::unbase64;

const LIST: &str = "/wardeon.v1.NotificationService/ListChannels";
const SET: &str = "/wardeon.v1.NotificationService/SetChannel";
const DELETE: &str = "/wardeon.v1.NotificationService/DeleteChannel";
const TEST: &str = "/wardeon.v1.NotificationService/TestChannel";
const CHATS: &str = "/wardeon.v1.NotificationService/ListTelegramChats";

pub(super) const TOKEN: &str = "123456:a-secret-token";
pub(super) const LONG: Duration = Duration::from_secs(20);

const OWN_RULES: &str = "\
title: Something loud
id: test-loud
level: critical
logsource:
  product: linux
detection:
  sel:
    message|contains: loud
  condition: sel
wardeon:
  group-by: [user.name]
---
title: Something odd
id: test-odd
level: high
logsource:
  product: linux
detection:
  sel:
    message|contains: odd
  condition: sel
wardeon:
  group-by: [user.name]
---
title: Something faint
id: test-faint
level: medium
logsource:
  product: linux
detection:
  sel:
    message|contains: faint
  condition: sel
wardeon:
  group-by: [user.name]
";

/// What somebody was sent over HTTP.
#[derive(Clone)]
pub(super) struct Got {
    pub(super) path: String,
    head: String,
    body: Vec<u8>,
}

impl Got {
    pub(super) fn header(&self, name: &str) -> &str {
        let of = |l: &str| {
            l.split_once(':')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
        };
        let line = self.head.lines().find(|l| of(l)).unwrap_or_default();
        line.split_once(':')
            .map(|(_, v)| v.trim())
            .unwrap_or_default()
    }

    pub(super) fn json(&self) -> Value {
        from_slice(&self.body).unwrap()
    }

    pub(super) fn text(&self, name: &str) -> String {
        let v = self.json();
        let v = name.split('.').try_fold(&v, |v, n| v.get(n));
        v.and_then(Value::as_str).unwrap_or_default().to_owned()
    }
}

/// What to answer: the status and more of the head, and the body. `None` is
/// never.
type Answer = Option<(&'static str, String)>;
type Answers = Arc<Mutex<Box<dyn FnMut(&Got) -> Answer + Send>>>;

/// A server that keeps what it is sent.
pub(super) struct Desk {
    addr: String,
    got: Arc<Mutex<Vec<Got>>>,
    answers: Answers,
}

impl Desk {
    pub(super) fn open(answers: impl FnMut(&Got) -> Answer + Send + 'static) -> Desk {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = door.local_addr().unwrap().to_string();
        let got = Arc::new(Mutex::new(Vec::new()));
        let answers: Answers = Arc::new(Mutex::new(Box::new(answers)));
        let (keep, say) = (Arc::clone(&got), Arc::clone(&answers));
        // Ends with the tests.
        std::thread::spawn(move || {
            for c in door.incoming().flatten() {
                let (keep, say) = (Arc::clone(&keep), Arc::clone(&say));
                std::thread::spawn(move || {
                    let _ = serve(c, &keep, &say);
                });
            }
        });
        Desk { addr, got, answers }
    }

    /// One that takes everything.
    pub(super) fn good() -> Desk {
        Desk::open(|_| Some(("200 OK", OK.to_owned())))
    }

    pub(super) fn answer(&self, with: impl FnMut(&Got) -> Answer + Send + 'static) {
        *self.answers.lock().unwrap() = Box::new(with);
    }

    pub(super) fn all(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }

    /// What came, once it is `n` things or after a while.
    pub(super) fn until(&self, n: usize) -> Vec<Got> {
        let deadline = Instant::now() + LONG;
        while self.all().len() < n && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.all()
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// What Telegram says to a message; a webhook's answer is not read.
const OK: &str = r#"{"ok":true,"result":{"message_id":1}}"#;

fn serve(mut c: TcpStream, keep: &Mutex<Vec<Got>>, say: &Answers) -> std::io::Result<()> {
    c.set_read_timeout(Some(LONG))?;
    let mut from = BufReader::new(c.try_clone()?);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if from.read_line(&mut head)? == 0 {
            return Ok(());
        }
    }
    let mut got = Got {
        path: head.split(' ').nth(1).unwrap_or_default().to_owned(),
        head,
        body: Vec::new(),
    };
    let size = got.header("content-length").parse().unwrap_or(0);
    from.take(size).read_to_end(&mut got.body)?;
    let answer = say.lock().unwrap()(&got);
    keep.lock().unwrap().push(got);
    let Some((status, body)) = answer else {
        std::thread::sleep(LONG * 3);
        return Ok(());
    };
    let size = body.len();
    write!(
        c,
        "HTTP/1.1 {status}\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n{body}"
    )
}

/// A mail server without TLS that keeps what it is told, and takes no mail
/// for `nobody`.
pub(super) fn post_office() -> (u16, Arc<Mutex<String>>) {
    let door = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = door.local_addr().unwrap().port();
    let said = Arc::new(Mutex::new(String::new()));
    let keep = Arc::clone(&said);
    std::thread::spawn(move || {
        for c in door.incoming().flatten() {
            let _ = take_mail(c, &keep);
        }
    });
    (port, said)
}

fn take_mail(mut c: TcpStream, keep: &Mutex<String>) -> std::io::Result<()> {
    c.set_read_timeout(Some(LONG))?;
    let mut from = BufReader::new(c.try_clone()?);
    c.write_all(b"220 mail.example.com ESMTP\r\n")?;
    let mut in_mail = false;
    loop {
        let mut line = String::new();
        if from.read_line(&mut line)? == 0 {
            return Ok(());
        }
        keep.lock().unwrap().push_str(&line);
        let reply = match (in_mail, line.trim_end()) {
            (true, ".") => {
                in_mail = false;
                "250 taken"
            }
            (true, _) => continue,
            (_, "DATA") => {
                in_mail = true;
                "354 go on"
            }
            (_, l) if l.contains("nobody") => "550 there is no such person",
            (_, "QUIT") => "221 bye",
            _ => "250 fine",
        };
        write!(c, "{reply}\r\n")?;
    }
}

/// A hub with two rules of the test's own that finds Telegram at `desk`.
pub(super) fn hub(dir: &Dir, desk: &Desk) -> Running {
    let rules = dir.path().join("own");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("own.yml"), OWN_RULES).unwrap();
    let (telegram, rules) = (desk.url(), rules.display().to_string());
    Running::with(dir, |n| match n {
        "WARDEON_HUB_TELEGRAM" => Some(telegram.clone()),
        "WARDEON_HUB_RULES" => Some(rules.clone()),
        _ => None,
    })
}

pub(super) fn channel(name: &str, to: To) -> pb::Channel {
    pb::Channel {
        name: name.to_owned(),
        enabled: true,
        // Changing a channel is an alert too, which is less severe.
        min_severity: pb::Severity::High,
        to: Some(to),
        ..pb::Channel::default()
    }
}

pub(super) fn chat(id: &str) -> To {
    To::Telegram(pb::TelegramChannel {
        token: TOKEN.to_owned(),
        chat_id: id.to_owned(),
    })
}

pub(super) fn webhook(url: &str) -> To {
    To::Webhook(pb::WebhookChannel {
        url: url.to_owned(),
        ..pb::WebhookChannel::default()
    })
}

pub(super) fn mail(port: u16, security: pb::MailSecurity, to: &[&str]) -> To {
    To::Email(pb::EmailChannel {
        host: "127.0.0.1".to_owned(),
        port: port.into(),
        security,
        from: "wardeon@example.com".to_owned(),
        to: to.iter().map(|a| (*a).to_owned()).collect(),
        ..pb::EmailChannel::default()
    })
}

impl Running {
    pub(super) fn set(&self, channel: pb::Channel) -> Result<pb::SetChannelResponse, String> {
        let channel = Some(channel);
        self.call(SET, &pb::SetChannelRequest { channel }.encode_to_vec())
    }

    fn channels(&self) -> Vec<pb::ChannelStatus> {
        let all: pb::ListChannelsResponse = self.call(LIST, b"").unwrap();
        all.channels
    }

    /// How the only channel is, once it `is`.
    fn channel_until(&self, is: impl Fn(&pb::ChannelStatus) -> bool) -> pb::ChannelStatus {
        let deadline = Instant::now() + LONG;
        loop {
            let c = self.channels().pop().unwrap();
            if is(&c) || Instant::now() > deadline {
                return c;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn try_out(&self, id: u64) -> Result<pb::TestChannelResponse, String> {
        self.call(TEST, &pb::TestChannelRequest { id }.encode_to_vec())
    }

    /// Opens an alert about each of `who`, one after the other.
    fn opens(&self, message: &str, who: &[&str]) {
        for who in who {
            let mut b = Batch::new();
            b.clear("web-01");
            let mut e = Event::new(state::now(), "app", Limits::DEFAULT);
            e.set_message(message);
            e.push_field("user.name", who);
            b.push(&e);
            self.push(&b).unwrap();
        }
    }
}

/// Whom an alert sent to a webhook is about.
fn about(got: &[Got]) -> Vec<String> {
    let of = |g: &Got| {
        let v = g.json();
        let about = v.get("data")?.get("about")?.as_array()?.first()?;
        about.get("value")?.as_str().map(str::to_owned)
    };
    got.iter().map(|g| of(g).unwrap_or_default()).collect()
}

#[test]
fn a_chat_is_told_at_once_and_of_what_follows_in_one_message() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    hub.opens("loud before anybody asked", &["old"]);
    let c = pb::Channel {
        console_url: "https://wardeon.example.com".to_owned(),
        ..channel("On call", chat("-42"))
    };
    let id = hub.set(c).unwrap().id;
    let begun = Instant::now();
    hub.opens("faint, and nobody wants to know", &["x"]);
    hub.opens("loud", &["ann", "bob"]);
    let got = desk.until(1);
    assert!(begun.elapsed() < Duration::from_secs(5));
    assert_eq!(
        got.first().unwrap().path,
        format!("/bot{TOKEN}/sendMessage")
    );
    assert_eq!(got.first().unwrap().text("chat_id"), "-42");
    assert_eq!(got.first().unwrap().text("parse_mode"), "HTML");
    let text = got.first().unwrap().text("text");
    assert!(text.starts_with("<b>2 new alerts</b>\n🔴 "), "{text}");
    assert!(text.contains("<code>ann</code>") && text.contains("<code>bob</code>"));
    let ids: Vec<u64> = hub.alerts().iter().map(|a| a.id).collect();
    assert_eq!(
        ids.iter().filter(|i| text.contains(&i.to_string())).count(),
        2
    );
    let s = hub.channel_until(|c| c.sent_unix_nanos > 0);
    assert!(state::now() - s.sent_unix_nanos < 10 * SEC);
    assert_eq!((s.problem.as_str(), s.retry_unix_nanos), ("", 0));
    // More of the same is no news. What is comes no sooner than ten seconds
    // after the first message, together.
    hub.opens("loud", &["ann", "cat", "dan"]);
    let text = desk.until(2).pop().unwrap().text("text");
    assert!(begun.elapsed() > Duration::from_secs(10));
    assert!(text.starts_with("<b>2 new alerts</b>\n"), "{text}");
    assert!(text.contains("cat") && text.contains("dan") && !text.contains("ann"));
    // Off is off.
    let off = pb::Channel {
        id,
        enabled: false,
        ..channel("On call", chat("-42"))
    };
    hub.set(off).unwrap();
    let text = desk.until(3).pop().unwrap().text("text");
    assert_eq!(
        text,
        "<b>Wardeon:</b> gembit changed the channel &quot;On call&quot;: it is off."
    );
    hub.opens("loud", &["eve"]);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(desk.all().len(), 3);
}

#[test]
fn a_program_is_sent_every_alert_once_in_order_and_signed_even_over_a_restart() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let running = hub(&dir, &desk);
    let url = format!("{}/hook/secret-path", desk.url());
    let set = running.set(channel("Pager", webhook(&url))).unwrap();
    running.opens("odd", &["a", "b"]);
    running.opens("loud", &["c"]);
    let got = desk.until(3);
    assert_eq!(about(&got), ["a", "b", "c"]);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_of(&set.signing_secret).unwrap());
    for g in &got {
        assert_eq!(g.path, "/hook/secret-path");
        let (id, at) = (g.header("webhook-id"), g.header("webhook-timestamp"));
        assert_eq!(id, format!("alert_{}", g.text("data.id")));
        assert!((state::now() / SEC - at.parse::<i64>().unwrap()).abs() < 20);
        let signed = [id.as_bytes(), b".", at.as_bytes(), b".", &g.body].concat();
        let signature = g.header("webhook-signature").strip_prefix("v1,").unwrap();
        hmac::verify(&key, &signed, &unbase64(signature).unwrap()).unwrap();
    }
    // It is away, and so is the hub for a while.
    desk.answer(|_| Some(("503 Service Unavailable", String::new())));
    running.opens("odd", &["d", "e"]);
    let s = running.channel_until(|c| !c.problem.is_empty());
    let origin = desk.url();
    assert_eq!(
        s.problem,
        format!("the server at {origin} answered with status 503")
    );
    assert!((25..=30).contains(&((s.retry_unix_nanos - state::now()) / SEC)));
    assert!(running.stop(Duration::from_secs(8)));
    desk.answer(|_| Some(("200 OK", String::new())));
    let before = desk.all().len();
    let running = hub(&dir, &desk);
    running.opens("odd", &["f"]);
    let got = desk.until(before + 3);
    assert_eq!(about(got.get(before..).unwrap()), ["d", "e", "f"]);
    assert!(
        running
            .channel_until(|c| c.sent_unix_nanos > 0)
            .problem
            .is_empty()
    );
    // The address and the secret are told to nobody again.
    let all = text(&running.post(LIST, "json", b"{}"));
    assert!(
        all.contains(&origin) && !all.contains("secret-path"),
        "{all}"
    );
    assert!(!all.contains(&set.signing_secret));
    assert!(running.stop(Duration::from_secs(8)));
    let running = hub(&dir, &desk);
    running.opens("odd", &["g"]);
    let got = desk.until(before + 4);
    assert_eq!(about(got.get(before + 3..).unwrap()), ["g"]);
}

#[test]
fn what_opened_is_told_though_the_channel_never_worked_before_the_hub_stopped() {
    let dir = Dir::new();
    let desk = Desk::open(|_| Some(("503 Service Unavailable", String::new())));
    let running = hub(&dir, &desk);
    let url = format!("{}/hook", desk.url());
    let id = running.set(channel("Pager", webhook(&url))).unwrap().id;
    running.opens("odd", &["a"]);
    running.channel_until(|c| !c.problem.is_empty());
    assert!(running.stop(Duration::from_secs(8)));
    desk.answer(|_| Some(("200 OK", String::new())));
    let before = desk.all().len();
    let running = hub(&dir, &desk);
    let got = desk.until(before + 1);
    assert_eq!(about(got.get(before..).unwrap()), ["a"]);
    assert!(running.stop(Duration::from_secs(8)));
    // A note that is ahead of every alert, as from another hub, silences
    // nothing.
    let told = format!("wardeon-told 1\n{id} {} 0\n", u64::MAX);
    std::fs::write(dir.path().join("told"), told).unwrap();
    let running = hub(&dir, &desk);
    running.opens("odd", &["b"]);
    let got = desk.until(before + 2);
    assert_eq!(about(got.get(before..).unwrap()), ["a", "b"]);
    drop(running);
}

#[test]
fn a_mail_goes_to_everybody_and_not_without_the_tls_that_was_asked_for() {
    let dir = Dir::new();
    let hub = hub(&dir, &Desk::good());
    let (port, said) = post_office();
    let to = ["ann@example.com", "nobody@example.com"];
    let c = channel("Mail", mail(port, pb::MailSecurity::None, &to));
    hub.set(c).unwrap();
    hub.opens("loud <b>", &["ann"]);
    let s = hub.channel_until(|c| c.sent_unix_nanos > 0);
    let all = said.lock().unwrap().clone();
    assert!(all.contains("MAIL FROM:<wardeon@example.com>"), "{all}");
    assert!(all.contains("RCPT TO:<ann@example.com>"), "{all}");
    assert!(
        all.contains("\r\nFrom: Wardeon <wardeon@example.com>\r\n"),
        "{all}"
    );
    assert!(all.contains("\r\nSubject: [Wardeon] Critical: Something loud on web-01\r\n"));
    assert!(all.contains("\r\nAuto-Submitted: auto-generated\r\n"));
    let body = all.split_once("base64\r\n\r\n").unwrap().1;
    let body = body.split_once("\r\n.\r\n").unwrap().0.replace("\r\n", "");
    let body = String::from_utf8(unbase64(&body).unwrap()).unwrap();
    assert!(body.contains("\r\nuser: ann\r\n"), "{body}");
    assert!(body.contains("\r\nevent: loud <b>\r\n"), "{body}");
    // Sent, but not to all.
    let but = "not taken for nobody@example.com: 550 there is no such person";
    assert_eq!(s.problem, but);

    let (port, said) = post_office();
    let mut to = mail(port, pb::MailSecurity::Starttls, &["ann@example.com"]);
    if let To::Email(m) = &mut to {
        (m.user, m.password) = ("ann".into(), "a secret".into());
    }
    let id = hub.set(channel("Strict", to)).unwrap().id;
    let no = hub.try_out(id).unwrap_err();
    assert!(
        no.contains("failed_precondition") && no.contains("STARTTLS"),
        "{no}"
    );
    let all = said.lock().unwrap().clone();
    assert!(all.starts_with("EHLO ") && !all.contains("MAIL"), "{all}");
    assert!(!all.contains("AUTH"), "{all}");
}

#[test]
fn a_server_that_never_answers_keeps_nobody_else_waiting() {
    let (dir, good) = (Dir::new(), Desk::good());
    let stuck = Desk::open(|_| None);
    let hub = hub(&dir, &good);
    let stuck_url = format!("{}/a", stuck.url());
    let id = hub.set(channel("Stuck", webhook(&stuck_url))).unwrap().id;
    let good_url = format!("{}/b", good.url());
    hub.set(channel("Good", webhook(&good_url))).unwrap();
    hub.opens("odd", &["a"]);
    assert_eq!(stuck.until(1).len(), 1);
    let begun = Instant::now();
    hub.opens("odd", &["b", "c"]);
    assert_eq!(about(&good.until(3)), ["a", "b", "c"]);
    assert!(begun.elapsed() < Duration::from_secs(5));
    // Nor may more than a few wait for it, or keep the hub from ending.
    let body = pb::TestChannelRequest { id }.encode_to_vec();
    let (ended, ends) = mpsc::channel();
    for _ in 0..6 {
        let mut c = TcpStream::connect(&hub.addr).unwrap();
        let (session, size) = (&hub.session, body.len());
        let head = format!(
            "POST {TEST} HTTP/1.1\r\nhost: x\r\n{session}content-type: application/proto\r\n\
             connect-protocol-version: 1\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n"
        );
        c.write_all(&[head.as_bytes(), &body].concat()).unwrap();
        let ended = ended.clone();
        std::thread::spawn(move || {
            let mut answer = String::new();
            let _ = c.read_to_string(&mut answer);
            let _ = ended.send(answer);
        });
    }
    for _ in 0..2 {
        let answer = ends.recv_timeout(LONG).unwrap();
        assert!(answer.contains("resource_exhausted"), "{answer}");
    }
    assert_eq!(stuck.until(5).len(), 5);
    assert!(ends.recv_timeout(Duration::from_millis(200)).is_err());
    assert!(hub.stop(Duration::from_secs(8)));
}

#[test]
fn a_message_from_before_a_channel_was_off_is_not_taken_for_a_new_one() {
    /// A server that says that it was sent something, and answers when told.
    fn slow() -> (Desk, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let ((say, came), (go, wait)) = (mpsc::channel(), mpsc::channel());
        let desk = Desk::open(move |_| {
            let _ = say.send(());
            let _ = wait.recv_timeout(LONG);
            Some(("200 OK", String::new()))
        });
        (desk, came, go)
    }
    let ((old, old_came, old_go), (new, new_came, new_go)) = (slow(), slow());
    let dir = Dir::new();
    let hub = hub(&dir, &old);
    let mut c = channel("Pager", webhook(&format!("{}/a", old.url())));
    c.id = hub.set(c.clone()).unwrap().id;
    hub.opens("odd", &["a"]);
    old_came.recv_timeout(LONG).unwrap();
    c.enabled = false;
    hub.set(c.clone()).unwrap();
    (c.enabled, c.to) = (true, Some(webhook(&format!("{}/b", new.url()))));
    hub.set(c).unwrap();
    hub.opens("odd", &["b"]);
    new_came.recv_timeout(LONG).unwrap();
    // The old one ends while the new one is under way, and says nothing
    // about it: what opens now has to wait.
    old_go.send(()).unwrap();
    old.until(1);
    hub.opens("odd", &["c"]);
    // Longer than the hub leaves between two messages.
    std::thread::sleep(Duration::from_millis(1500));
    drop(new_go);
    assert_eq!(about(&new.until(2)), ["b", "c"]);
    assert_eq!(about(&old.all()), ["a"]);
    assert!(hub.stop(Duration::from_secs(8)));
}

/// What Telegram says when it was asked too often. It asks for one second,
/// and gets ten.
fn slow_down(_: &Got) -> Answer {
    let head = "429 Too Many Requests\r\nretry-after: 1";
    let body = r#"{"ok":false,"description":"slow down"}"#;
    Some((head, body.to_owned()))
}

#[test]
fn a_channel_that_keeps_failing_is_an_alert_until_it_works() {
    let (dir, desk) = (Dir::new(), Desk::open(slow_down));
    let hub = hub(&dir, &desk);
    hub.set(channel("On call", chat("1"))).unwrap();
    hub.opens("loud", &["ann"]);
    let deeds = |what: &str| {
        let deadline = Instant::now() + LONG * 3;
        while hub.deeds(what).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        hub.deeds(what).len()
    };
    assert_eq!(deeds("channel-failing"), 1);
    let tried = desk.all().len();
    assert_eq!(tried, 4);
    let titles: Vec<_> = hub.alerts().into_iter().map(|a| a.title).collect();
    assert!(
        titles.iter().any(|t| t == "Alerts cannot be sent"),
        "{titles:?}"
    );
    desk.answer(|_| Some(("200 OK", OK.to_owned())));
    assert_eq!(deeds("channel-working"), 1);
    let text = desk.all().get(tried).unwrap().text("text");
    assert!(text.contains("<code>ann</code>") && text.contains("Alerts cannot be sent"));
}

#[test]
fn a_test_that_works_ends_the_wait_after_a_failure() {
    let (dir, desk) = (Dir::new(), Desk::open(slow_down));
    let hub = hub(&dir, &desk);
    let id = hub.set(channel("On call", chat("1"))).unwrap().id;
    hub.opens("loud", &["ann"]);
    let s = hub.channel_until(|c| !c.problem.is_empty());
    assert_eq!(s.problem, "Telegram says \"slow down\"");
    // The test fails too, and says why.
    let no = hub.try_out(id).unwrap_err();
    assert!(no.contains("slow down") && !no.contains(TOKEN), "{no}");
    let tried = desk.all().len();
    assert_eq!(tried, 2);
    desk.answer(|_| Some(("200 OK", OK.to_owned())));
    hub.try_out(id).unwrap();
    // What waited comes right after it, and not when it was to be tried.
    let got = desk.until(tried + 2);
    let said = |n: usize| got.get(n).unwrap().text("text");
    assert!(said(tried).contains("This is a test"));
    assert!(said(tried + 1).contains("<code>ann</code>"));
    let s = hub.channel_until(|c| c.sent_unix_nanos > 0);
    assert_eq!((s.problem.as_str(), s.retry_unix_nanos), ("", 0));
}

#[test]
fn a_failure_with_other_settings_keeps_nothing_waiting() {
    let (go, wait) = mpsc::channel::<()>();
    let old = Desk::open(move |_| {
        let _ = wait.recv_timeout(LONG);
        Some(("503 Service Unavailable", String::new()))
    });
    let (dir, new) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &new);
    let mut c = channel("Pager", webhook(&format!("{}/a", old.url())));
    c.id = hub.set(c.clone()).unwrap().id;
    hub.opens("odd", &["a"]);
    // The channel leads elsewhere before the first server has answered.
    std::thread::sleep(Duration::from_millis(300));
    c.to = Some(webhook(&format!("{}/b", new.url())));
    hub.set(c).unwrap();
    let begun = Instant::now();
    drop(go);
    assert_eq!(about(&new.until(1)), ["a"]);
    assert_eq!(about(&old.all()).first().unwrap(), "a");
    assert!(begun.elapsed() < Duration::from_secs(10));
    let s = hub.channel_until(|c| c.sent_unix_nanos > 0);
    assert_eq!((s.problem.as_str(), s.retry_unix_nanos), ("", 0));
}

#[test]
fn more_than_goes_in_one_turn_is_told_in_the_next() {
    let dir = Dir::new();
    let desk = Desk::open(|_| Some(("503 Service Unavailable", String::new())));
    let running = hub(&dir, &desk);
    let url = format!("{}/hook", desk.url());
    running.set(channel("Pager", webhook(&url))).unwrap();
    let who: Vec<_> = (0..103).map(|n| format!("user-{n}")).collect();
    let who: Vec<_> = who.iter().map(String::as_str).collect();
    // One rule does not open that many.
    let (one, other) = who.split_at(60);
    running.opens("odd", one);
    running.opens("loud", other);
    running.channel_until(|c| !c.problem.is_empty());
    assert!(running.stop(Duration::from_secs(8)));
    desk.answer(|_| Some(("200 OK", String::new())));
    let before = desk.all().len();
    // Nothing else opens that would wake it.
    let running = hub(&dir, &desk);
    let got = desk.until(before + who.len());
    assert_eq!(about(got.get(before..).unwrap()), who);
    drop(running);
}

#[test]
fn a_channel_for_reports_alone_is_told_of_no_alert_until_it_is_for_both() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    let mut c = channel("Reports", chat("1"));
    c.only_reports = true;
    c.id = hub.set(c.clone()).unwrap().id;
    hub.opens("loud", &["ann"]);
    assert!(!hub.alerts().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    assert!(desk.all().is_empty());
    // From now on it is, and of none from before.
    c.only_reports = false;
    hub.set(c.clone()).unwrap();
    hub.opens("loud", &["bob"]);
    let got = desk.until(1).pop().unwrap().text("text");
    assert!(got.contains("bob") && !got.contains("ann"), "{got}");
    // That alerts stop coming is told where they came.
    c.only_reports = true;
    hub.set(c).unwrap();
    let got = desk.until(2).pop().unwrap().text("text");
    assert!(got.ends_with("it sends only reports now."), "{got}");
    // Somebody else still is, so the hub looks at each alert.
    hub.set(channel("On call", chat("2"))).unwrap();
    hub.opens("loud", &["eve"]);
    let got = desk.until(3).pop().unwrap();
    assert_eq!(got.text("chat_id"), "2");
    // Longer than the first would wait to put more into the message.
    std::thread::sleep(Duration::from_secs(11));
    assert_eq!(desk.all().len(), 3);
}

#[test]
fn whoever_changes_a_channel_is_told_of_where_it_led_before() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    let id = hub.set(channel("On call", chat("1"))).unwrap().id;
    let change = |change: &dyn Fn(&mut pb::Channel)| {
        let mut c = pb::Channel {
            id,
            ..channel("On call", chat("1"))
        };
        change(&mut c);
        hub.set(c).unwrap();
    };
    // A name is nobody's business.
    change(&|c| c.name = "Night".into());
    change(&|c| c.min_severity = pb::Severity::Critical);
    let told = |n: usize| {
        let g = desk.until(n).pop().unwrap();
        (g.text("chat_id"), g.text("text"))
    };
    let (to, text) = told(1);
    let begins = "<b>Wardeon:</b> gembit changed the channel ";
    let want = "&quot;Night&quot;: it sends new critical alerts now.";
    assert_eq!((to.as_str(), text), ("1", format!("{begins}{want}")));
    change(&|c| {
        c.min_severity = pb::Severity::Critical;
        c.to = Some(chat("2"));
    });
    let want = "&quot;On call&quot;: it leads elsewhere now.";
    assert_eq!(told(2), ("1".to_owned(), format!("{begins}{want}")));
    // Nobody reads there what no longer comes, so nobody is told.
    change(&|c| {
        c.enabled = false;
        c.to = Some(chat("2"));
    });
    assert_eq!(told(3).0, "2", "that it is off");
    change(&|c| {
        c.enabled = false;
        c.to = Some(chat("3"));
    });
    change(&|c| c.to = Some(chat("2")));
    let gone: pb::DeleteChannelResponse = hub
        .call(DELETE, &pb::DeleteChannelRequest { id }.encode_to_vec())
        .unwrap();
    assert_eq!(gone, pb::DeleteChannelResponse::default());
    let (to, text) = told(4);
    assert_eq!(to, "2");
    assert!(
        text.contains("gembit removed the channel &quot;On call&quot;"),
        "{text}"
    );
    assert!(hub.channels().is_empty());
    let deeds =
        |action: &str| -> Vec<String> { hub.deeds(action).into_iter().map(|(m, _)| m).collect() };
    let from = " from 127.0.0.1";
    assert_eq!(
        deeds("channel-added"),
        [format!(
            "gembit added the channel \"On call\", which sends new alerts that are high or more severe by Telegram{from}"
        )]
    );
    assert_eq!(deeds("channel-changed").len(), 6);
    assert_eq!(
        deeds("channel-removed"),
        [format!(
            "gembit removed the channel \"On call\" for alerts{from}"
        )]
    );
    let of = |a: &pb::Alert| a.title == "Where alerts are sent was changed";
    assert_eq!(hub.alerts().iter().filter(|a| of(a)).count(), 1);
    let again = hub.call::<pb::DeleteChannelResponse>(
        DELETE,
        &pb::DeleteChannelRequest { id }.encode_to_vec(),
    );
    assert!(again.unwrap_err().contains("gone already"));
    assert!(hub.try_out(id).unwrap_err().contains("not_found"));
}

#[test]
fn a_chat_that_moved_is_followed() {
    let dir = Dir::new();
    let desk = Desk::open(|g| {
        if g.text("chat_id") == "-7" {
            let to = r#"{"ok":false,"error_code":400,"description":"group chat was upgraded to a supergroup chat","parameters":{"migrate_to_chat_id":-1007}}"#;
            return Some(("400 Bad Request", to.to_owned()));
        }
        Some(("200 OK", OK.to_owned()))
    });
    let running = hub(&dir, &desk);
    running.set(channel("On call", chat("-7"))).unwrap();
    running.opens("loud", &["ann"]);
    let got = desk.until(2);
    assert_eq!(got.get(1).unwrap().text("chat_id"), "-1007");
    assert_eq!(
        got.first().unwrap().text("text"),
        got.get(1).unwrap().text("text")
    );
    running.channel_until(|c| c.sent_unix_nanos > 0);
    assert!(running.stop(Duration::from_secs(8)));
    let running = hub(&dir, &desk);
    let c = running.channels().pop().unwrap().channel.unwrap();
    assert!(matches!(c.to, Some(To::Telegram(t)) if t.chat_id == "-1007" && t.token.is_empty()));
}

#[test]
fn a_channel_is_told_what_opens_right_after_it_was_added() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    // Each while the task is still busy with the one before.
    let all: Vec<String> = (0..MAX_CHANNELS).map(|n| format!("user-{n}")).collect();
    for who in &all {
        let to = webhook(&format!("{}/{who}", desk.url()));
        hub.set(channel(who, to)).unwrap();
        hub.opens("loud", &[who]);
    }
    let told = |who: &String| {
        let got = desk.all();
        let got = got.iter().filter(|g| g.path == format!("/{who}"));
        about(&got.cloned().collect::<Vec<_>>()).contains(who)
    };
    let deadline = Instant::now() + LONG;
    while !all.iter().all(told) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let not: Vec<_> = all.iter().filter(|w| !told(w)).collect();
    assert!(not.is_empty(), "not told: {not:?}");
}

#[test]
fn a_chat_is_followed_only_to_where_a_group_can_go() {
    let dir = Dir::new();
    // A person, and from a group that has moved already.
    let desk = Desk::open(|g| {
        let to = if g.text("chat_id") == "-7" { 5 } else { -1009 };
        let no = format!(
            r#"{{"ok":false,"description":"moved","parameters":{{"migrate_to_chat_id":{to}}}}}"#
        );
        Some(("400 Bad Request", no))
    });
    let hub = hub(&dir, &desk);
    for id in ["-7", "-1008"] {
        hub.set(channel(id, chat(id))).unwrap();
    }
    hub.opens("loud", &["ann"]);
    let deadline = Instant::now() + LONG;
    while hub.channels().iter().any(|c| c.problem.is_empty()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    for c in hub.channels() {
        assert_eq!(c.problem, "Telegram says \"moved\"");
        let c = c.channel.unwrap();
        assert!(matches!(c.to, Some(To::Telegram(t)) if t.chat_id == c.name));
    }
    assert_eq!(desk.all().len(), 2);
}

#[test]
fn a_test_says_in_words_what_is_wrong_and_no_secret() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    let origin = desk.url();
    let hook = webhook(&format!("{origin}/hook/secret-path"));
    let id = hub.set(channel("Pager", hook)).unwrap().id;
    for (status, want) in [
        (
            "302 Found",
            "sends on to another address (status 302); give that one instead",
        ),
        ("410 Gone", "wants no more of these (status 410)"),
        ("500 Oh", "answered with status 500"),
    ] {
        desk.answer(move |_| Some((status, String::new())));
        let no = hub.try_out(id).unwrap_err();
        assert!(
            no.contains(&format!("the server at {origin} {want}")),
            "{no}"
        );
        assert!(!no.contains("secret-path"), "{no}");
    }
    // A server may repeat what it was sent.
    desk.answer(|g| {
        let no = format!(r#"{{"ok":false,"description":"no {}"}}"#, g.path);
        Some(("400 Bad Request", no))
    });
    let id = hub.set(channel("On call", chat("5"))).unwrap().id;
    let no = hub.try_out(id).unwrap_err();
    assert!(no.contains("Telegram says") && !no.contains(TOKEN), "{no}");
    let req = pb::ListTelegramChatsRequest {
        channel_id: id,
        ..pb::ListTelegramChatsRequest::default()
    };
    let no = hub
        .call::<pb::ListTelegramChatsResponse>(CHATS, &req.encode_to_vec())
        .unwrap_err();
    assert!(no.contains("Telegram says") && !no.contains(TOKEN), "{no}");
    // Nor does a token lead to another address.
    let before = desk.all().len();
    let req = pb::ListTelegramChatsRequest {
        token: "123456:a/../../other".to_owned(),
        ..req
    };
    let no = hub
        .call::<pb::ListTelegramChatsResponse>(CHATS, &req.encode_to_vec())
        .unwrap_err();
    assert!(no.contains("a bot's token is like"), "{no}");
    assert_eq!(desk.all().len(), before);
    // Taken for some is not taken.
    let (port, _) = post_office();
    let to = ["ann@example.com", "nobody@example.com"];
    let id = hub
        .set(channel("Mail", mail(port, pb::MailSecurity::None, &to)))
        .unwrap()
        .id;
    let no = hub.try_out(id).unwrap_err();
    assert!(no.contains("not taken for nobody@example.com"), "{no}");
}

#[test]
fn the_chats_of_a_bot_are_found_by_its_token_or_its_channel() {
    let dir = Dir::new();
    let desk = Desk::open(|g| {
        if !g.path.contains(TOKEN) {
            let no = r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#;
            return Some(("401 Unauthorized", no.to_owned()));
        }
        let updates = r#"{"ok":true,"result":[
            {"update_id":1,"message":{"chat":{"id":5,"type":"private","first_name":"Ann","last_name":"Lee"}}},
            {"update_id":2,"my_chat_member":{"chat":{"id":-1009,"type":"supergroup","title":"Night shift"}}},
            {"update_id":3,"message":{"chat":{"id":5,"type":"private","first_name":"Ann","last_name":"Lee"}}},
            {"update_id":4,"poll":{"id":"x"}}]}"#;
        Some(("200 OK", updates.to_owned()))
    });
    let hub = hub(&dir, &desk);
    let chats = |token: &str, channel_id| {
        let token = token.to_owned();
        let req = pb::ListTelegramChatsRequest { token, channel_id };
        hub.call::<pb::ListTelegramChatsResponse>(CHATS, &req.encode_to_vec())
            .map(|r| {
                r.chats
                    .into_iter()
                    .map(|c| (c.id, c.title))
                    .collect::<Vec<_>>()
            })
    };
    let want = [("5", "Ann Lee"), ("-1009", "Night shift")];
    let want = want.map(|(id, title)| (id.to_owned(), title.to_owned()));
    assert_eq!(chats(TOKEN, 0).unwrap(), want);
    let id = hub.set(channel("On call", chat("5"))).unwrap().id;
    assert_eq!(chats("", id).unwrap(), want);
    let no = chats("9:wrong", id).unwrap_err();
    assert!(
        no.contains("failed_precondition") && no.contains("@BotFather"),
        "{no}"
    );
    assert!(!no.contains("9:wrong"), "{no}");
    assert!(chats("", 0).unwrap_err().contains("a bot's token"));
    assert!(desk.all().iter().all(|g| g.path.ends_with("/getUpdates")));
}
