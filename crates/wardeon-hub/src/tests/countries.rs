// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The country of an address, from the list to the event.

use super::*;

#[test]
fn an_event_is_stored_with_the_country_of_its_address() {
    let (dir, from) = (Dir::new(), Dir::new());
    let list = from.path().join("list.csv");
    std::fs::write(&list, "203.0.113.0,203.0.113.255,NL\n").unwrap();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_COUNTRIES").then(|| list.display().to_string())
    });
    let status = || hub.status().countries.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while status().ranges == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let now = status();
    assert!(
        now.is_on && now.got_unix_nanos > 0 && now.problem.is_empty(),
        "{now:?}"
    );

    hub.push(&failed_logins(1, "203.0.113.7", state::now()))
        .unwrap();
    hub.push(&failed_logins(1, "192.0.2.7", state::now()))
        .unwrap();
    let query = r#"source.geo.country_iso_code = "NL""#.to_owned();
    let req = pb::SearchEventsRequest {
        query,
        ..Default::default()
    };
    let path = "/wardeon.v1.HubService/SearchEvents";
    let found: pb::SearchEventsResponse = hub.call(path, &req.encode_to_vec()).unwrap();
    assert_eq!(found.events.len(), 1);
    let fields = &found.events.first().unwrap().fields;
    let ip = fields.iter().find(|f| f.name == "source.ip");
    assert_eq!(ip.unwrap().value, "203.0.113.7");
}
