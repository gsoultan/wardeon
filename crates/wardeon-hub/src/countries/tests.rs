// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use kinetio_http::compress::{Deflater, crc32};
use wardeon_core::Limits;

use super::*;
use crate::testing::Dir;

/// The middle of January 2027, and of the month after.
const JANUARY: i64 = 1_800_000_000 * 1_000_000_000;
const FEBRUARY: i64 = JANUARY + 30 * 86_400 * 1_000_000_000;
const OLD: &str = "203.0.113.0,203.0.113.255,NL\n198.51.100.0,198.51.100.255,US\n";
const NEW: &str = "203.0.113.0,203.0.113.255,DE\n";

fn gzip(text: &str) -> Vec<u8> {
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    Deflater::new().compress(text.as_bytes(), &mut b);
    b.extend_from_slice(&crc32(0, text.as_bytes()).to_le_bytes());
    b.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
    b
}

fn place(c: &Countries, a: &str) -> String {
    c.table().find(a).unwrap_or_default().to_owned()
}

#[test]
fn the_list_of_a_month_is_got_once_and_the_last_one_until_there_is_a_new_one() {
    let (dir, from) = (Dir::new(), Dir::new());
    let at = |month: &str| from.path().join(format!("list-{month}.csv.gz"));
    let source = Source::File(at("YYYY-MM"));
    let c = Countries::open(dir.path(), source.clone()).unwrap();
    assert!(!c.is_new(JANUARY));
    assert_eq!(c.status().ranges, 0);
    assert!(
        c.refresh(JANUARY)
            .unwrap_err()
            .contains("none for this month")
    );

    std::fs::write(at("2026-12"), gzip(OLD)).unwrap();
    c.refresh(JANUARY).unwrap();
    assert_eq!(place(&c, "203.0.113.7"), "NL");
    let s = c.status();
    assert_eq!((s.year, s.month, s.got_unix_nanos), (2026, 12, JANUARY));
    assert!(!c.is_new(JANUARY));
    // The same one is not got again.
    std::fs::write(at("2026-12"), gzip(NEW)).unwrap();
    c.refresh(JANUARY).unwrap();
    assert_eq!(place(&c, "203.0.113.7"), "NL");

    // What is no list leaves the one there is.
    std::fs::write(at("2027-01"), "<html>Sorry</html>").unwrap();
    assert!(c.refresh(JANUARY).unwrap_err().contains("no list"));
    std::fs::write(at("2027-01"), gzip(NEW).get(..30).unwrap()).unwrap();
    assert!(c.refresh(JANUARY).unwrap_err().contains("unpack"));
    assert_eq!(place(&c, "198.51.100.1"), "US");

    std::fs::write(at("2027-01"), gzip(NEW)).unwrap();
    c.refresh(JANUARY).unwrap();
    assert!(c.is_new(JANUARY));
    assert!(!c.is_new(FEBRUARY));
    assert_eq!(place(&c, "203.0.113.7"), "DE");
    assert_eq!(place(&c, "198.51.100.1"), "");

    // After a start it is all here, unless nobody wants it any more.
    let c = Countries::open(dir.path(), source.clone()).unwrap();
    assert!(c.is_new(JANUARY));
    assert_eq!(place(&c, "203.0.113.7"), "DE");
    let c = Countries::open(dir.path(), Source::Off).unwrap();
    assert!(c.table().is_empty());
    std::fs::write(dir.path().join(FILE), "broken").unwrap();
    let c = Countries::open(dir.path(), source).unwrap();
    assert!(c.table().is_empty());
}

#[test]
fn a_list_without_a_month_in_its_name_is_got_each_time() {
    let (dir, from) = (Dir::new(), Dir::new());
    let file = from.path().join("list.csv");
    std::fs::write(&file, OLD).unwrap();
    let c = Countries::open(dir.path(), Source::File(file.clone())).unwrap();
    c.refresh(JANUARY).unwrap();
    assert_eq!(c.status().month, 0);
    assert!(!c.is_new(JANUARY));
    std::fs::write(&file, NEW).unwrap();
    c.refresh(JANUARY).unwrap();
    assert_eq!(place(&c, "203.0.113.7"), "DE");
}

#[test]
fn an_event_says_where_its_addresses_are() {
    let t = Table::read(OLD).unwrap();
    let mark = |fields: &[(&str, &str)]| {
        let mut e = Event::new(1, "app", Limits::DEFAULT);
        fields.iter().for_each(|(n, v)| {
            e.push_field(n, v);
        });
        t.mark(&mut e);
        let of = |n| e.field(n).unwrap_or("").to_owned();
        (of(ecs::SOURCE_COUNTRY), of(ecs::DESTINATION_COUNTRY))
    };
    let (us, nl, none) = ("US".to_owned(), "NL".to_owned(), String::new());
    let (from, to) = (
        ("source.ip", "198.51.100.1"),
        ("destination.ip", "203.0.113.7"),
    );
    assert_eq!(mark(&[from, to]), (us.clone(), nl));
    assert_eq!(
        mark(&[("source.ip", "10.0.0.1")]),
        (none.clone(), none.clone())
    );
    // What a sender says is believed of what nobody here knows only.
    let said = (ecs::SOURCE_COUNTRY, "FR");
    assert_eq!(mark(&[from, said]), (us, none.clone()));
    assert_eq!(
        mark(&[("source.ip", "192.0.2.1"), said]),
        ("FR".into(), none)
    );
}

/// Whose list it is, is said where it is used.
#[test]
fn only_what_is_from_db_ip_is_called_so() {
    for (from, is) in [
        (
            Source::Web("https://download.db-ip.com/free/x.gz".into()),
            true,
        ),
        (
            Source::Web("http://mirror.example/DBIP-country.csv".into()),
            true,
        ),
        (
            Source::File("/srv/dbip-country-lite-YYYY-MM.csv.gz".into()),
            true,
        ),
        (Source::File("/srv/countries.csv".into()), false),
        (Source::Off, false),
    ] {
        assert_eq!(from.is_db_ip(), is, "{from:?}");
    }
}
