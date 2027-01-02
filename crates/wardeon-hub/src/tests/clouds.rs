// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The logs of AWS, from a bucket to the events, with a bucket that is a
//! server of this test.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::sync::Mutex;

use kinetio_http::compress::{Deflater, gzip};
use wardeon_core::time;

use super::*;

const LIST: &str = "/wardeon.v1.CloudService/ListCloudAccounts";
const SET: &str = "/wardeon.v1.CloudService/SetCloudAccount";
const READ: &str = "/wardeon.v1.CloudService/ReadCloudAccount";
const REMOVE: &str = "/wardeon.v1.CloudService/RemoveCloudAccount";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const ACCOUNT: &str = "AWSLogs/111122223333/";

/// What is in the bucket: the files and when they came, and what was asked
/// for.
#[derive(Default)]
struct Shelf {
    files: BTreeMap<String, (i64, Vec<u8>)>,
    asked: Vec<String>,
    /// What everything is answered with instead.
    refuses: Option<(&'static str, String)>,
    /// How long each answer takes.
    slow: Duration,
}

/// A server that answers as S3 does, a few names at a time.
struct S3 {
    addr: String,
    shelf: Arc<Mutex<Shelf>>,
}

impl S3 {
    fn open() -> S3 {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = door.local_addr().unwrap().to_string();
        let shelf = Arc::new(Mutex::new(Shelf::default()));
        let s = S3 {
            addr,
            shelf: Arc::clone(&shelf),
        };
        // Ends with the tests.
        std::thread::spawn(move || {
            for c in door.incoming().flatten() {
                let shelf = Arc::clone(&shelf);
                std::thread::spawn(move || serve(&c, &shelf));
            }
        });
        s
    }

    /// Puts a file of `log` into the bucket that came `ago` seconds ago, in
    /// the folder of that day.
    fn put(&self, log: &str, region: &str, name: &str, ago: i64, bytes: &[u8]) {
        let came = state::now() / SEC - ago;
        let day = time::Time(came * SEC).to_string();
        let day = day.get(..10).unwrap().replace('-', "/");
        let name = format!("{ACCOUNT}{log}/{region}/{day}/{name}");
        let mut shelf = self.shelf.lock().unwrap();
        shelf.files.insert(name, (came, bytes.to_vec()));
    }

    fn trail(&self, region: &str, name: &str, ago: i64, entries: &[String]) {
        let stamp = time::Time((state::now() / SEC - ago) * SEC).to_string();
        let digits: String = stamp.chars().filter(|c| !"-:".contains(*c)).collect();
        let minute = digits.get(..13).unwrap();
        let name = format!("111122223333_CloudTrail_{region}_{minute}Z_{name}.json.gz");
        let text = format!("{{\"Records\":[{}]}}", entries.join(","));
        self.put("CloudTrail", region, &name, ago, &packed(text.as_bytes()));
    }

    /// How often a file with `part` in its name was asked for.
    fn had(&self, part: &str) -> usize {
        let shelf = self.shelf.lock().unwrap();
        let had = |a: &&String| !a.contains('?') && a.contains(part);
        shelf.asked.iter().filter(had).count()
    }

    fn refuse(&self, with: Option<(&'static str, &str)>) {
        let with = with.map(|(s, t)| (s, t.to_owned()));
        self.shelf.lock().unwrap().refuses = with;
    }
}

fn packed(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    gzip(&mut Deflater::new(), text, &mut out);
    out
}

fn serve(c: &TcpStream, shelf: &Mutex<Shelf>) {
    let mut from = BufReader::new(c);
    loop {
        let mut line = String::new();
        if from.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut head = String::new();
        while from.read_line(&mut head).unwrap_or(0) > 2 {}
        let (slow, (status, body)) = {
            let mut shelf = shelf.lock().unwrap();
            shelf.asked.push(path.clone());
            (shelf.slow, answer_to(&path, &head, &shelf))
        };
        std::thread::sleep(slow);
        let out = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        let mut to = c;
        if to
            .write_all(out.as_bytes())
            .and_then(|()| to.write_all(&body))
            .is_err()
        {
            return;
        }
    }
}

fn answer_to(path: &str, head: &str, shelf: &Shelf) -> (String, Vec<u8>) {
    use std::fmt::Write as _;
    if let Some((status, text)) = &shelf.refuses {
        return ((*status).to_owned(), text.clone().into_bytes());
    }
    let signed = "authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/";
    if !head.to_lowercase().contains(&signed.to_lowercase()) || head.contains(SECRET) {
        return ("400 Bad Request".into(), Vec::new());
    }
    let Some((_, query)) = path.split_once('?') else {
        let name = path.strip_prefix("/acme-trail/").unwrap_or_default();
        return match shelf.files.get(name) {
            Some((_, bytes)) => ("200 OK".into(), bytes.clone()),
            None => ("404 Not Found".into(), b"<Code>NoSuchKey</Code>".to_vec()),
        };
    };
    // What is signed has them in order, and S3 refuses any other.
    if !query.split('&').is_sorted() {
        return ("403 Forbidden".into(), Vec::new());
    }
    let of = |key: &str| {
        let pair = query
            .split('&')
            .find_map(|p| p.split_once('=').filter(|(k, _)| *k == key));
        pair.map(|(_, v)| v.replace("%2F", "/")).unwrap_or_default()
    };
    let (prefix, folders) = (of("prefix"), !of("delimiter").is_empty());
    let after = of("start-after").max(of("continuation-token"));
    let mut names: Vec<(String, String)> = Vec::new();
    for (name, (came, bytes)) in &shelf.files {
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let (key, text) = match rest.split_once('/') {
            Some((folder, _)) if folders => {
                let f = format!("{prefix}{folder}/");
                let text = format!("<CommonPrefixes><Prefix>{f}</Prefix></CommonPrefixes>");
                (f, text)
            }
            _ => {
                let came = time::Time(came * SEC);
                let text = format!(
                    "<Contents><Key>{name}</Key><LastModified>{came}</LastModified>\
                     <Size>{}</Size></Contents>",
                    bytes.len()
                );
                (name.clone(), text)
            }
        };
        if key > after && names.last().is_none_or(|(last, _)| *last != key) {
            names.push((key, text));
        }
    }
    let more = names.len() > 2;
    names.truncate(2);
    let mut s = String::from("<?xml version=\"1.0\"?>\n<ListBucketResult>");
    let _ = write!(s, "<IsTruncated>{more}</IsTruncated>");
    if more {
        let last = names.last().map(|(k, _)| k.as_str()).unwrap_or_default();
        let _ = write!(s, "<NextContinuationToken>{last}</NextContinuationToken>");
    }
    s.extend(names.iter().map(|(_, t)| t.as_str()));
    s.push_str("</ListBucketResult>");
    ("200 OK".into(), s.into_bytes())
}

/// A sign-in to the console of AWS as CloudTrail writes it.
fn sign_in_of(who: &str, ago: i64) -> String {
    let when = time::Time((state::now() / SEC - ago) * SEC).to_string();
    format!(
        r#"{{"eventVersion":"1.08","userIdentity":{{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/{who}","accountId":"111122223333","userName":"{who}"}},"eventTime":"{when}","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.7","userAgent":"Mozilla/5.0","requestParameters":null,"responseElements":{{"ConsoleLogin":"Success"}},"additionalEventData":{{"MFAUsed":"No"}},"eventID":"id-{who}","eventType":"AwsConsoleSignIn","recipientAccountId":"111122223333"}}"#
    )
}

fn hub(dir: &Dir, s3: &S3) -> Running {
    let at = format!("http://{}", s3.addr);
    Running::with(dir, |n| (n == "WARDEON_HUB_S3").then(|| at.clone()))
}

fn account(name: &str) -> pb::CloudAccount {
    pb::CloudAccount {
        id: 0,
        name: name.into(),
        enabled: true,
        aws: Some(pb::AwsLogs {
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: SECRET.into(),
            bucket: "acme-trail".into(),
            region: "eu-west-1".into(),
            prefix: String::new(),
            cloudtrail: true,
            guardduty: true,
        }),
    }
}

impl Running {
    fn set_cloud(&self, account: pb::CloudAccount) -> Result<u64, String> {
        let req = pb::SetCloudAccountRequest {
            account: Some(account),
        };
        let res = self.call_as::<pb::SetCloudAccountResponse>(&self.session, SET, &req);
        res.map(|r| r.id)
    }

    fn clouds(&self) -> Vec<pb::CloudAccountStatus> {
        self.call::<pb::ListCloudAccountsResponse>(LIST, b"")
            .unwrap()
            .accounts
    }

    /// The only account once the hub is done with it.
    fn cloud(&self) -> pb::CloudAccountStatus {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let one = self.clouds().into_iter().next().unwrap();
            if !one.is_reading || Instant::now() > deadline {
                return one;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Has it read once more.
    fn read_again(&self, id: u64) -> pb::CloudAccountStatus {
        let req = pb::ReadCloudAccountRequest { id };
        self.call_as::<pb::ReadCloudAccountResponse>(&self.session, READ, &req)
            .unwrap();
        self.cloud()
    }

    fn who_signed_in(&self) -> Vec<String> {
        let all = self.search("source=aws.cloudtrail event.action=ConsoleLogin", 100);
        let mut all: Vec<_> = all.iter().map(|e| field(e, "user.name")).collect();
        all.sort();
        all
    }
}

#[test]
fn each_file_of_a_bucket_is_read_once() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "old", 9000, &[sign_in_of("old", 9000)]);
    for (n, who) in ["ann", "ben", "cat", "dan", "eve"].iter().enumerate() {
        let ago = 1500 - 60 * i64::try_from(n).unwrap();
        s3.trail("eu-west-1", who, ago, &[sign_in_of(who, ago)]);
    }
    s3.trail(
        "us-east-1",
        "two",
        900,
        &[sign_in_of("fay", 950), sign_in_of("gus", 940)],
    );
    let finding = r#"{"schemaVersion":"2.0","accountId":"111122223333","region":"eu-west-1","id":"f1","type":"Backdoor:EC2/C&CActivity.B!DNS","severity":8,"title":"The EC2 instance i-1 calls a command and control server","createdAt":"2027-01-02T08:00:00Z","updatedAt":"2027-01-02T08:00:00Z","service":{"serviceName":"guardduty"}}"#;
    s3.put(
        "GuardDuty",
        "eu-west-1",
        "a.jsonl.gz",
        600,
        &packed(finding.as_bytes()),
    );

    let hub = hub(&dir, &s3);
    let id = hub.set_cloud(account("acme-aws")).unwrap();
    let now = hub.cloud();
    assert_eq!(
        (now.problem.as_str(), now.entries, now.left_out),
        ("", 8, 0)
    );
    assert!(now.read_unix_nanos > 0);
    let people = ["ann", "ben", "cat", "dan", "eve", "fay", "gus"];
    assert_eq!(hub.who_signed_in(), people);
    // What came long before the account was added is not.
    assert_eq!(s3.had("_old"), 0);
    let found = hub.search("source=aws.guardduty", 10);
    let e = found.first().unwrap();
    assert_eq!(
        (found.len(), field(e, "agent.name")),
        (1, "acme-aws".into())
    );

    // Nothing new, and nothing is read twice.
    assert_eq!(hub.read_again(id).entries, 8);
    // One that comes later than files with a later name, and a region that
    // was not there.
    s3.trail("eu-west-1", "hal", 1700, &[sign_in_of("hal", 1700)]);
    assert_eq!(hub.read_again(id).entries, 9);
    drop(hub);

    // And so it stays when the hub starts again.
    let hub = self::hub(&dir, &s3);
    assert_eq!(hub.cloud().entries, 0);
    s3.trail("eu-west-1", "ivy", 30, &[sign_in_of("ivy", 40)]);
    assert_eq!(hub.read_again(id).entries, 1);
    assert_eq!(hub.who_signed_in().len(), 9);
    for who in people {
        assert!(s3.had(&format!("_{who}.")) <= 1, "{who}");
    }
    assert_eq!(s3.had("_two."), 1);
}

#[test]
fn the_accounts_of_an_organization_are_read_from_its_folder() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "a", 600, &[sign_in_of("ann", 600)]);
    {
        let mut shelf = s3.shelf.lock().unwrap();
        let files = std::mem::take(&mut shelf.files);
        let moved = files.into_iter().map(|(name, f)| {
            let of = "AWSLogs/o-a1b2c3d4e5/";
            (name.replacen("AWSLogs/", of, 1), f)
        });
        shelf.files = moved.collect();
    }
    let hub = hub(&dir, &s3);
    hub.set_cloud(account("acme-aws")).unwrap();
    let now = hub.cloud();
    assert_eq!((now.problem.as_str(), now.entries), ("", 1));
    assert_eq!(hub.who_signed_in(), ["ann"]);
}

#[test]
fn every_region_is_read_and_no_log_that_is_not_wanted() {
    let (dir, s3) = (Dir::new(), S3::open());
    // More folders than there are in one list.
    for (region, who) in [("a-1", "ann"), ("b-1", "ben"), ("c-1", "cat")] {
        s3.trail(region, who, 600, &[sign_in_of(who, 600)]);
    }
    s3.put("GuardDuty", "a-1", "f1.jsonl.gz", 600, &packed(b"{}"));
    s3.put("CloudTrail", "a-1", "big.gz", 600, &vec![0; 17 << 20]);
    let hub = hub(&dir, &s3);
    let mut a = account("acme-aws");
    a.id = hub.set_cloud(a.clone()).unwrap();
    let now = hub.cloud();
    assert_eq!((now.problem.as_str(), now.entries), ("", 4));
    assert!(now.left_out_last.contains("big.gz: it is larger than"));
    assert_eq!((now.left_out, s3.had("big.gz")), (1, 0));

    // It is known where GuardDuty writes, but nobody asked for that now.
    a.aws.as_mut().unwrap().guardduty = false;
    hub.set_cloud(a.clone()).unwrap();
    hub.cloud();
    s3.put("GuardDuty", "a-1", "f2.jsonl.gz", 60, &packed(b"{}"));
    hub.read_again(a.id);
    assert_eq!((s3.had("f1.jsonl"), s3.had("f2.jsonl")), (1, 0));
}

#[test]
fn an_account_that_moves_to_another_folder_is_read_from_there_at_once() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "ann", 600, &[sign_in_of("ann", 600)]);
    let hub = hub(&dir, &s3);
    let mut a = account("acme-aws");
    a.aws.as_mut().unwrap().guardduty = false;
    a.id = hub.set_cloud(a.clone()).unwrap();
    hub.cloud();
    s3.trail("eu-west-1", "ben", 500, &[sign_in_of("ben", 500)]);
    {
        let mut shelf = s3.shelf.lock().unwrap();
        let files = std::mem::take(&mut shelf.files);
        let moved = files.into_iter().map(|(n, f)| (format!("logs/{n}"), f));
        shelf.files = moved.filter(|(n, _)| n.contains("_ben.")).collect();
    }
    a.aws.as_mut().unwrap().prefix = "logs".into();
    hub.set_cloud(a).unwrap();
    assert_eq!(hub.cloud().problem, "");
    assert_eq!(hub.who_signed_in(), ["ann", "ben"]);
}

#[test]
fn what_came_while_an_account_was_off_is_not_read_when_it_is_on_again() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "ann", 9000, &[sign_in_of("ann", 9000)]);
    let hub = hub(&dir, &s3);
    let mut a = account("acme-aws");
    a.id = hub.set_cloud(a.clone()).unwrap();
    hub.cloud();
    a.enabled = false;
    hub.set_cloud(a.clone()).unwrap();
    drop(hub);
    // As if it had been off for a day: it was read to here.
    let at = dir.path().join(format!("cloud/{}.at", a.id));
    let text = std::fs::read_to_string(&at).unwrap();
    let day = state::now() / SEC - 86_400;
    let old: Vec<_> = text
        .lines()
        .map(|l| match l.split_once(' ') {
            Some(("looked", _)) => format!("looked {day}"),
            Some(("place", rest)) => {
                let folder = rest.splitn(3, ' ').nth(2).unwrap();
                format!("place {} {day} {folder}", day / 86_400)
            }
            _ => l.to_owned(),
        })
        .collect();
    std::fs::write(&at, old.join("\n") + "\n").unwrap();

    let before = s3.shelf.lock().unwrap().asked.len();
    let hub = self::hub(&dir, &s3);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(s3.shelf.lock().unwrap().asked.len(), before);
    a.enabled = true;
    hub.set_cloud(a).unwrap();
    let now = hub.cloud();
    assert_eq!((now.problem.as_str(), s3.had("_ann.")), ("", 0));
}

#[test]
fn a_file_nobody_can_read_is_left_out_and_told() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "ann", 900, &[sign_in_of("ann", 900)]);
    let half = packed(sign_in_of("x", 1).as_bytes());
    let half = half.get(..60).unwrap();
    s3.put("CloudTrail", "eu-west-1", "x_broken.json.gz", 800, half);
    s3.trail("eu-west-1", "ben", 700, &[sign_in_of("ben", 700)]);
    // Entries that are none do not stop the others.
    let odd = [
        "{}".to_owned(),
        r#"{"eventName":7}"#.to_owned(),
        sign_in_of("cat", 600),
    ];
    s3.trail("eu-west-1", "odd", 600, &odd);

    let hub = hub(&dir, &s3);
    let id = hub.set_cloud(account("acme-aws")).unwrap();
    let now = hub.cloud();
    assert_eq!((now.problem.as_str(), now.left_out), ("", 1));
    assert!(now.left_out_last.contains("x_broken.json.gz: it is broken"));
    assert_eq!(hub.who_signed_in(), ["ann", "ben", "cat"]);
    assert_eq!(hub.read_again(id).left_out, 1);
    assert_eq!(s3.had("x_broken"), 1);
}

#[test]
fn what_is_wrong_with_an_account_is_said_and_gone_once_it_is_not() {
    let (dir, s3) = (Dir::new(), S3::open());
    let hub = hub(&dir, &s3);
    let id = hub.set_cloud(account("acme-aws")).unwrap();
    assert!(
        hub.cloud()
            .problem
            .contains("nothing to read under AWSLogs/")
    );
    let said = [
        (
            "SignatureDoesNotMatch",
            "this is not the secret of the access key",
        ),
        ("AccessDenied", "s3:ListBucket"),
        ("InvalidAccessKeyId", "does not know this access key"),
    ];
    for (code, words) in said {
        s3.refuse(Some((
            "403 Forbidden",
            &format!("<Error><Code>{code}</Code></Error>"),
        )));
        assert!(hub.read_again(id).problem.contains(words), "{code}");
    }
    s3.refuse(Some(("200 OK", "<html>a page to sign in</html>")));
    assert!(hub.read_again(id).problem.contains("no answer of S3"));
    s3.refuse(None);
    s3.trail("eu-west-1", "ann", 60, &[sign_in_of("ann", 60)]);
    let now = hub.read_again(id);
    assert_eq!((now.problem.as_str(), now.entries), ("", 1));
}

#[test]
fn a_secret_is_told_to_nobody_and_goes_with_its_key_only() {
    let (dir, s3) = (Dir::new(), S3::open());
    let hub = hub(&dir, &s3);
    let id = hub.set_cloud(account("acme-aws")).unwrap();
    hub.cloud();
    let all = text(&hub.post(LIST, "json", b"{}"));
    assert!(
        all.contains("AKIAEXAMPLE") && !all.contains(SECRET),
        "{all}"
    );
    let events = hub.search("source=wardeon.hub", 100);
    assert!(events.iter().all(|e| !format!("{e:?}").contains(SECRET)));

    // Without one, the one there was stays.
    let mut a = account("acme");
    a.id = id;
    a.aws.as_mut().unwrap().secret_access_key.clear();
    hub.set_cloud(a.clone()).unwrap();
    hub.cloud();
    s3.trail("eu-west-1", "ann", 60, &[sign_in_of("ann", 60)]);
    assert_eq!(hub.read_again(id).problem, "");
    a.aws.as_mut().unwrap().access_key_id = "AKIAOTHER".into();
    let why = hub.set_cloud(a).unwrap_err();
    assert!(why.contains("give the secret of the access key"), "{why}");

    let deeds = hub.deeds("cloud-account-changed");
    let did = "gembit changed the cloud account \"acme-aws\" and called it \"acme\", which has \
               CloudTrail and GuardDuty in the bucket acme-trail and is on from 127.0.0.1";
    assert_eq!(deeds.first().map(|d| d.0.as_str()), Some(did));

    // Who only looks may see the list, and no more.
    let viewer = hub.access.let_in("eve");
    let seen = hub.call_as::<pb::ListCloudAccountsResponse>(
        &viewer,
        LIST,
        &pb::ListCloudAccountsRequest {},
    );
    assert_eq!(seen.unwrap().accounts.len(), 1);
    let gone = pb::RemoveCloudAccountRequest { id };
    let no = hub.call_as::<pb::RemoveCloudAccountResponse>(&viewer, REMOVE, &gone);
    assert!(no.unwrap_err().starts_with("HTTP/1.1 403"));
    hub.call_as::<pb::RemoveCloudAccountResponse>(&hub.session, REMOVE, &gone)
        .unwrap();
    assert_eq!(hub.clouds().len(), 0);
    let left = std::fs::read_dir(dir.path().join("cloud")).unwrap().count();
    assert_eq!(left, 0);
}

#[test]
fn a_name_is_an_agents_a_devices_or_an_accounts() {
    let (dir, s3) = (Dir::new(), S3::open());
    let hub = hub(&dir, &s3);
    let why = hub.set_cloud(account("web-01")).unwrap_err();
    assert!(
        why.contains("there is an agent called web-01 already"),
        "{why}"
    );
    let why = hub.set_cloud(account("wardeon-hub")).unwrap_err();
    assert!(why.contains("the hub's own name"), "{why}");
    hub.set_cloud(account("acme-aws")).unwrap();
    let why = hub.set_cloud(account("acme-2")).unwrap_err();
    assert!(why.contains("acme-aws reads this bucket already"), "{why}");
    let add = hub.json(
        "/wardeon.v1.AgentService/AddAgent",
        r#"{"name":"acme-aws"}"#,
    );
    assert!(
        add.contains("there is a cloud account called acme-aws already"),
        "{add}"
    );
    let add = r#"{"device":{"name":"acme-aws","addresses":["192.0.2.1"]}}"#;
    let add = hub.json("/wardeon.v1.DeviceService/AddDevice", add);
    assert!(
        add.contains("there is a cloud account called acme-aws already"),
        "{add}"
    );
}

#[test]
fn one_that_is_off_is_not_read_and_the_hub_stops_while_it_reads() {
    let (dir, s3) = (Dir::new(), S3::open());
    s3.trail("eu-west-1", "ann", 60, &[sign_in_of("ann", 60)]);
    let hub = hub(&dir, &s3);
    let mut a = account("acme-aws");
    a.enabled = false;
    a.id = hub.set_cloud(a.clone()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(s3.shelf.lock().unwrap().asked.is_empty());
    let req = pb::ReadCloudAccountRequest { id: a.id };
    let no = hub.call_as::<pb::ReadCloudAccountResponse>(&hub.session, READ, &req);
    assert!(no.unwrap_err().contains("this account is off"));

    s3.shelf.lock().unwrap().slow = Duration::from_secs(30);
    a.enabled = true;
    hub.set_cloud(a).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while s3.shelf.lock().unwrap().asked.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(hub.clouds().first().is_some_and(|c| c.is_reading));
    assert!(hub.stop(Duration::from_secs(8)));
}
