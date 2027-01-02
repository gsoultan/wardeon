// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading a bucket of Amazon's S3, which is where AWS puts its logs.
//!
//! Two calls are all it takes: one that lists names, and one that gets a file.
//! Each is signed with the secret of an access key (Signature Version 4), and
//! the secret itself is never sent.

use std::fmt::Write as _;

use aws_lc_rs::{digest, hmac};
use kinetio_http::client::Client;
use wardeon_core::time;

use crate::outside;

/// What a request without a body has as the hash of it.
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// The names in one answer: the most S3 gives.
const MAX_NAMES: usize = 1000;
/// The longest name S3 has for a file.
const MAX_KEY: usize = 1024;

/// An access key, and the secret of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub id: String,
    pub secret: String,
}

/// A bucket, and who reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct Bucket {
    /// Where S3 is, such as `https://s3.eu-west-1.amazonaws.com`.
    pub at: String,
    pub region: String,
    pub name: String,
    pub key: Key,
}

/// Why something was not had.
#[derive(Debug, PartialEq, Eq)]
pub enum No {
    /// There is no such file.
    Gone,
    /// In words, for who looks after the hub.
    Other(String),
}

/// Some of the names in a bucket.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub files: Vec<File>,
    /// What is before the next `/` of the others, if that was asked for.
    pub folders: Vec<String>,
    /// What to ask with for those after them.
    pub next: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct File {
    pub name: String,
    /// When it came, in seconds since 1970.
    pub came: i64,
    pub size: u64,
}

/// Where S3 is in `region`.
pub fn s3(region: &str) -> String {
    let china = if region.starts_with("cn-") { ".cn" } else { "" };
    format!("https://s3.{region}.amazonaws.com{china}")
}

impl Bucket {
    /// Names that begin with `prefix` and come after `after`. With `folders`
    /// what is further down is left out, and only its folder named.
    pub async fn list(
        &self,
        client: &Client,
        prefix: &str,
        after: &str,
        folders: bool,
        next: Option<&str>,
    ) -> Result<Page, No> {
        let mut query = vec![("list-type", "2"), ("prefix", prefix)];
        if folders {
            query.push(("delimiter", "/"));
        }
        if let Some(n) = next {
            query.push(("continuation-token", n));
        } else if !after.is_empty() {
            query.push(("start-after", after));
        }
        let body = self.ask(client, "", &mut query).await?;
        page(&String::from_utf8_lossy(&body))
            .ok_or_else(|| No::Other(format!("{}: this is no answer of S3", self.at)))
    }

    /// What is in the file `name`.
    pub async fn get(&self, client: &Client, name: &str) -> Result<Vec<u8>, No> {
        self.ask(client, name, &mut Vec::new()).await
    }

    async fn ask(
        &self,
        client: &Client,
        name: &str,
        query: &mut Vec<(&str, &str)>,
    ) -> Result<Vec<u8>, No> {
        // The name of a bucket may have dots, which no certificate covers.
        let path = format!("/{}/{}", self.name, encoded(name, true));
        query.sort_unstable();
        let query: Vec<_> = query
            .iter()
            .map(|(k, v)| format!("{}={}", encoded(k, false), encoded(v, false)))
            .collect();
        let query = query.join("&");
        let host = self.at.split("://").nth(1).unwrap_or_default();
        let now = stamp(crate::state::now());
        let signed = [
            ("host", host),
            ("x-amz-content-sha256", NOTHING),
            ("x-amz-date", &now),
        ];
        let authorization = sign(&self.key, &self.region, &path, &query, &signed, &now);
        let mark = if query.is_empty() { "" } else { "?" };
        let url = format!("{}{path}{mark}{query}", self.at);
        let asked = client
            .get(&url)
            .header("user-agent", &outside::agent())
            .header("x-amz-content-sha256", NOTHING)
            .header("x-amz-date", &now)
            .header("authorization", &authorization)
            .send();
        let away = |why: &dyn std::fmt::Display| No::Other(format!("{}: {why}", self.at));
        let res = asked.await.map_err(|e| away(&e))?;
        let status = res.status().as_u16();
        if status == 200 {
            return Ok(res.into_body());
        }
        let other = res.header("x-amz-bucket-region").unwrap_or("").to_owned();
        let body = res.into_body();
        let text = String::from_utf8_lossy(&body);
        Err(self.refused(status, &text, &other))
    }

    /// What S3 says no with, in words that say what to do about it.
    fn refused(&self, status: u16, text: &str, other: &str) -> No {
        let code = inside(text, "Code").next().unwrap_or("");
        if code == "NoSuchKey" {
            return No::Gone;
        }
        let (bucket, region) = (&self.name, &self.region);
        if status == 301 || code == "AuthorizationHeaderMalformed" {
            return No::Other(if other.is_empty() || other == region {
                format!("the bucket {bucket} is not in {region}")
            } else {
                format!("the bucket {bucket} is in {other}, not in {region}")
            });
        }
        No::Other(match code {
            "NoSuchBucket" => format!("there is no bucket {bucket}"),
            "AccessDenied" => format!(
                "AWS does not let this access key read the bucket {bucket}: it needs \
                 s3:ListBucket on the bucket and s3:GetObject on what is in it, and kms:Decrypt \
                 on the key if its files are encrypted with one"
            ),
            "InvalidAccessKeyId" => "AWS does not know this access key".into(),
            "SignatureDoesNotMatch" => "this is not the secret of the access key".into(),
            "RequestTimeTooSkewed" => "the clock of the hub is wrong, so AWS refuses it".into(),
            "" => format!("{}: it answered with status {status}", self.at),
            _ => {
                let said: String = inside(text, "Message").next().unwrap_or("").into();
                let said: String = xml(&said).chars().take(200).collect();
                format!("AWS says {code}: {said}")
            }
        })
    }
}

/// What goes into `authorization` for a GET of `path` with `query`. Both are
/// encoded, and the members of `query` and `headers` are in order.
fn sign(
    key: &Key,
    region: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    now: &str,
) -> String {
    let hash = headers.iter().find(|(n, _)| *n == "x-amz-content-sha256");
    let hash = hash.map_or(NOTHING, |(_, v)| v);
    let mut asked = format!("GET\n{path}\n{query}\n");
    for (name, value) in headers {
        let _ = writeln!(asked, "{name}:{value}");
    }
    let names: Vec<_> = headers.iter().map(|(n, _)| *n).collect();
    let names = names.join(";");
    let _ = write!(asked, "\n{names}\n{hash}");
    let day = now.get(..8).unwrap_or_default();
    let scope = format!("{day}/{region}/s3/aws4_request");
    let asked = hex(digest::digest(&digest::SHA256, asked.as_bytes()).as_ref());
    let text = format!("AWS4-HMAC-SHA256\n{now}\n{scope}\n{asked}");
    let with = |key: &[u8], what: &str| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), what.as_bytes())
    };
    let mut k = with(format!("AWS4{}", key.secret).as_bytes(), day);
    for part in [region, "s3", "aws4_request", &text] {
        k = with(k.as_ref(), part);
    }
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}",
        key.id,
        hex(k.as_ref())
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `nanos` since 1970 as AWS writes a time: `20130524T000000Z`.
fn stamp(nanos: i64) -> String {
    let text = time::Time(nanos).to_string();
    let (whole, _) = text.split_once(['.', 'Z']).unwrap_or((&text, ""));
    let digits = whole.chars().filter(|c| !matches!(c, '-' | ':'));
    digits.chain(['Z']).collect()
}

/// `text` as it goes into an address. In a path a `/` stays.
fn encoded(text: &str, path: bool) -> String {
    let mut s = String::with_capacity(text.len());
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                s.push(char::from(b));
            }
            b'/' if path => s.push('/'),
            _ => {
                let _ = write!(s, "%{b:02X}");
            }
        }
    }
    s
}

/// What is between each `<tag>` in `text` and its end.
fn inside<'t>(text: &'t str, tag: &str) -> impl Iterator<Item = &'t str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut rest = text;
    std::iter::from_fn(move || {
        let (_, after) = rest.split_once(&open)?;
        let (found, after) = after.split_once(&close)?;
        rest = after;
        Some(found)
    })
}

/// A text in XML as it reads.
fn xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let (name, left) = after.split_once(';').unwrap_or((after, ""));
        let code = name.strip_prefix('#').and_then(|n| {
            n.strip_prefix('x')
                .map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
        });
        match name {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => out.extend(code.and_then(char::from_u32)),
        }
        rest = left;
    }
    out.push_str(rest);
    out
}

/// Reads the answer to a list. `None` if it is none.
fn page(text: &str) -> Option<Page> {
    let all = text.split_once("<ListBucketResult")?.1;
    let one = |t: &str, tag| inside(t, tag).next().map(xml);
    let files = inside(all, "Contents").take(MAX_NAMES).map(|f| {
        Some(File {
            name: one(f, "Key").filter(|k| k.len() <= MAX_KEY)?,
            came: time::parse(&one(f, "LastModified")?)? / 1_000_000_000,
            size: one(f, "Size")?.parse().ok()?,
        })
    });
    let folders = inside(all, "CommonPrefixes").take(MAX_NAMES);
    Some(Page {
        files: files.collect::<Option<_>>()?,
        folders: folders.filter_map(|f| one(f, "Prefix")).collect(),
        next: one(all, "NextContinuationToken").filter(|n| !n.is_empty()),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key {
            id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        }
    }

    /// The examples in Amazon's own description of Signature Version 4.
    #[test]
    fn requests_are_signed_as_amazon_shows_it() {
        let now = stamp(1_369_353_600_000_000_000);
        assert_eq!(now, "20130524T000000Z");
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", NOTHING),
            ("x-amz-date", now.as_str()),
        ];
        for (query, want) in [
            (
                "lifecycle=",
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                "max-keys=2&prefix=J",
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ] {
            let signed = sign(&key(), "us-east-1", "/", query, &headers, &now);
            assert_eq!(
                signed,
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/\
                     aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={want}"
                )
            );
        }
    }

    #[test]
    fn a_name_goes_into_an_address_as_it_is() {
        assert_eq!(encoded("a b+c/d=é", true), "a%20b%2Bc/d%3D%C3%A9");
        assert_eq!(encoded("a/b", false), "a%2Fb");
        assert_eq!(s3("eu-west-1"), "https://s3.eu-west-1.amazonaws.com");
        assert_eq!(s3("cn-north-1"), "https://s3.cn-north-1.amazonaws.com.cn");
    }

    #[test]
    fn a_list_is_read_and_anything_else_is_none() {
        let text = r#"<?xml version="1.0"?><ListBucketResult xmlns="x"><Name>logs</Name><Prefix>a/</Prefix><NextContinuationToken>1/x+&amp;=</NextContinuationToken><Contents><Key>a/b&amp;c&#x2F;d.gz</Key><LastModified>2027-01-02T08:15:30.000Z</LastModified><ETag>"e"</ETag><Size>12</Size></Contents><CommonPrefixes><Prefix>a/x/</Prefix></CommonPrefixes><CommonPrefixes><Prefix>a/y/</Prefix></CommonPrefixes></ListBucketResult>"#;
        let want = Page {
            files: vec![File {
                name: "a/b&c/d.gz".into(),
                came: 1_798_877_730,
                size: 12,
            }],
            folders: vec!["a/x/".into(), "a/y/".into()],
            next: Some("1/x+&=".into()),
        };
        assert_eq!(page(text), Some(want));
        assert_eq!(
            page("<ListBucketResult></ListBucketResult>"),
            Some(Page::default())
        );
        for other in [
            "",
            "<html>hello</html>",
            &text.replace("<Size>12", "<Size>x"),
        ] {
            assert_eq!(page(other), None, "{other}");
        }
    }

    #[test]
    fn a_no_says_what_to_do_about_it() {
        let b = Bucket {
            at: s3("us-east-1"),
            region: "us-east-1".into(),
            name: "logs".into(),
            key: key(),
        };
        let said = |status, code: &str, other: &str| {
            let text = format!("<Error><Code>{code}</Code><Message>a &lt;b&gt;</Message></Error>");
            match b.refused(status, &text, other) {
                No::Other(why) => why,
                no => format!("{no:?}"),
            }
        };
        for (got, want) in [
            (said(404, "NoSuchKey", ""), "Gone"),
            (said(404, "NoSuchBucket", ""), "no bucket logs"),
            (said(403, "AccessDenied", ""), "s3:ListBucket"),
            (said(403, "InvalidAccessKeyId", ""), "does not know"),
            (said(403, "SignatureDoesNotMatch", ""), "not the secret"),
            (
                said(301, "PermanentRedirect", "eu-west-1"),
                "is in eu-west-1, not in us-east-1",
            ),
            (said(503, "SlowDown", ""), "AWS says SlowDown: a <b>"),
            (said(500, "", ""), "status 500"),
        ] {
            assert!(got.contains(want), "{got}");
        }
        for no in [said(403, "SignatureDoesNotMatch", ""), said(500, "", "")] {
            assert!(!no.contains("wJalr"), "{no}");
        }
    }
}
