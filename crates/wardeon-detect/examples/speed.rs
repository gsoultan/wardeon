// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Time per event, for the built-in rules and with thousands more:
//! `cargo run --release -p wardeon-detect --example speed`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::time::Instant;

use wardeon_core::{Event, Limits, ecs, source};
use wardeon_detect::builtin;
use wardeon_detect::decode::{Spare, decode};
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Ruleset, Source};

const LINES: &[(&str, &str)] = &[
    (
        "app",
        "level=info method=GET path=/api/v1/orders/48213 status=200 duration=12.4ms request_id=8f3a77c1 user=4412",
    ),
    (
        "file",
        "Dec 29 12:00:01 web-1 sshd[812]: Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2",
    ),
    (
        "file",
        "198.51.100.4 - - [29/Dec/2026:12:00:01 +0700] \"GET /products?colour=red&size=42 HTTP/1.1\" 200 51234 \"https://example.com/\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\"",
    ),
    (
        "systemd",
        "Started session-4412.scope - Session 4412 of User deploy.",
    ),
    (
        "file",
        "Dec 29 12:00:01 web-1 CRON[4412]: (root) CMD (/usr/lib/apt/apt.systemd.daily install)",
    ),
];

/// A line of each kind of firewall, as it comes over the network.
const DEVICES: &[(&str, &str)] = &[
    (
        "FortiGate",
        r#"<189>date=2026-12-29 time=12:00:01 devname="FGT-1" devid="FGT60F0000000000" eventtime=1798520401000000000 tz="+0700" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=203.0.113.7 srcport=51234 srcintf="wan1" srcintfrole="wan" dstip=192.0.2.1 dstport=3389 dstintf="lan" dstintfrole="lan" srccountry="Reserved" dstcountry="Reserved" sessionid=48213 proto=6 action="deny" policyid=0 policytype="policy" service="RDP" trandisp="noop" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0 appcat="unscanned" crscore=30 craction=131072 crlevel="high""#,
    ),
    (
        "Cisco ASA",
        r#"<164>Dec 29 2026 12:00:01 fw1 : %ASA-4-106023: Deny tcp src outside:203.0.113.7/51234 dst inside:192.0.2.1/22 by access-group "OUTSIDE_IN" [0x0, 0x0]"#,
    ),
    (
        "Palo Alto",
        r#"<14>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,TRAFFIC,drop,2561,2026/12/29 12:00:01,203.0.113.7,192.0.2.1,0.0.0.0,0.0.0.0,deny,,,not-applicable,vsys1,untrust,trust,ethernet1/1,,log,2026/12/29 12:00:01,0,1,51234,3389,0,0,0x0,tcp,deny,60,60,0,1,2026/12/29 12:00:01,0,any"#,
    ),
    (
        "pfSense",
        "<134>Dec 29 12:00:01 filterlog[91]: 4,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.7,192.0.2.1,51234,22,0,S,1,,64240,,mss",
    ),
    (
        "MikroTik",
        "firewall,info DROP input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.7:51234->192.0.2.1:8291, len 60",
    ),
    (
        "Linux",
        "<4>Dec 29 12:00:01 web-1 kernel: [ 1234.567890] [UFW BLOCK] IN=eth0 OUT= MAC=00:00 SRC=203.0.113.7 DST=192.0.2.1 LEN=60 TOS=0x00 PREC=0x00 TTL=50 ID=1 DF PROTO=TCP SPT=51234 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0",
    ),
    (
        "UniFi",
        "<14>Dec 29 12:00:01 UDM CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|UNIFIcategory=Audit UNIFIsubCategory=Access UNIFIhost=Office UDM UNIFIaccessMethod=web UNIFIadmin=Ann B src=10.0.0.5 msg=Ann B accessed UniFi Network using the web. Source IP: 10.0.0.5",
    ),
    (
        "JSON of Caddy",
        r#"{"level":"info","ts":1798801199.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"203.0.113.7","remote_port":"51234","client_ip":"203.0.113.7","proto":"HTTP/2.0","method":"GET","host":"shop.example","uri":"/index.php?id=1","headers":{"User-Agent":["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"],"Accept":["*/*"],"Referer":["https://shop.example/"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"shop.example"}},"bytes_read":0,"user_id":"","duration":0.002,"size":1234,"status":200,"resp_headers":{"Server":["Caddy"],"Content-Type":["text/html"]}}"#,
    ),
    (
        "JSON of Docker with JSON in it",
        r#"{"log":"{\"level\":30,\"time\":1798801199000,\"pid\":12,\"hostname\":\"api-1\",\"msg\":\"user logged in\",\"user\":\"ann\",\"ip\":\"203.0.113.7\"}\n","stream":"stdout","time":"2027-01-01T10:59:59.123456789Z"}"#,
    ),
    (
        "Suricata",
        r#"{"timestamp":"2027-01-01T10:59:59.069999+0000","flow_id":2013270258343824,"pcap_cnt":7,"event_type":"alert","src_ip":"203.0.113.7","src_port":51234,"dest_ip":"192.0.2.1","dest_port":80,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2034567,"rev":2,"signature":"ET EXPLOIT [Example] Log4j jndi, in the URI","category":"Attempted Administrator Privilege Gain","severity":1,"metadata":{"affected_product":["Any"],"attack_target":["Server"],"cve":["CVE_2021_44228"],"mitre_tactic_id":["TA0001"],"mitre_technique_id":["T1190"],"signature_severity":["Critical"]}},"http":{"hostname":"shop.example","url":"/?x=${jndi:ldap://203.0.113.9/a}","http_user_agent":"curl/8","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":2},"app_proto":"http","direction":"to_server","flow":{"pkts_toserver":4,"pkts_toclient":3,"bytes_toserver":305,"bytes_toclient":242,"start":"2027-01-01T10:59:59.009999+0000","src_ip":"203.0.113.7","dest_ip":"192.0.2.1","src_port":51234,"dest_port":80}}"#,
    ),
    (
        "Suricata in one line",
        "<33>Jan  1 15:25:15 fw suricata[91]: [Drop] [1:2034567:2] ET EXPLOIT [Example] Log4j jndi, in the URI [Classification: Attempted Administrator Privilege Gain] [Priority: 1] {TCP} 203.0.113.7:51234 -> 192.0.2.1:80",
    ),
];

/// `n` rules shaped like Sigma's public ones for commands and web requests.
fn more(n: usize) -> String {
    let mut out = String::new();
    for i in 0..n {
        let _ = write!(
            out,
            "title: Synthetic {i}\nid: s{i}\nlevel: low\nlogsource:\n  product: linux\n  category: process_creation\n\
             detection:\n  image:\n    Image|endswith: ['/tool{i}', '/tool{i}.bin']\n  args:\n    CommandLine|contains|all: ['--flag-{i}', ' -x{i}']\n\
             \x20 any:\n    CommandLine|contains: ['evil-{i}.example', 'drop{i}.sh', '/tmp/.{i}x']\n  filter:\n    user.name: svc{i}\n\
             \x20 condition: (image and args or any) and not filter\n---\n"
        );
    }
    out
}

fn main() {
    let mut events = Vec::new();
    for (source, text) in LINES {
        let mut e = Event::new(1, source, Limits::DEFAULT);
        e.set_message(text);
        e.push_field(ecs::HOST_NAME, "web-1");
        events.push(e);
    }
    const ROUNDS: usize = 200_000;
    let (mut e, mut spare) = (Event::new(0, "", Limits::DEFAULT), Spare::default());
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for src in &events {
            e.clone_from(src);
            decode(&mut e, &mut spare);
        }
    }
    let each = start.elapsed().as_nanos() as f64 / (ROUNDS * events.len()) as f64;
    println!("copying an event and naming its fields, in all below: {each:.0} ns");
    let set = Ruleset::load(&builtin::sources().collect::<Vec<_>>());
    let mut scratch = Scratch::new();
    for (name, text) in DEVICES {
        let mut src = Event::new(1, source::SYSLOG, Limits::DEFAULT);
        src.set_message(text);
        let start = Instant::now();
        for _ in 0..ROUNDS {
            e.clone_from(&src);
            decode(&mut e, &mut spare);
        }
        let named = start.elapsed().as_nanos() as f64 / ROUNDS as f64;
        let start = Instant::now();
        for _ in 0..ROUNDS {
            set.matches(&e, &mut scratch);
        }
        let matched = start.elapsed().as_nanos() as f64 / ROUNDS as f64;
        println!("{name}: its fields {named:.0} ns, the built-in rules {matched:.0} ns");
    }
    for extra in [0, 500, 3_000] {
        // Under the size one file may have.
        let files: Vec<String> = (0..extra / 250).map(|_| more(250)).collect();
        let files: Vec<String> = files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                f.replace("id: s", &format!("id: s{i}-"))
                    .replace("tool", &format!("tool{i}-"))
            })
            .collect();
        let mut sources: Vec<Source<'_>> = builtin::sources().collect();
        sources.extend(files.iter().map(|text| Source {
            origin: "synthetic",
            text,
        }));
        let start = Instant::now();
        let set = Ruleset::load(&sources);
        let loaded = start.elapsed();
        let mut scratch = Scratch::new();
        let (mut e, mut hits) = (Event::new(0, "", Limits::DEFAULT), 0);
        let start = Instant::now();
        for _ in 0..ROUNDS {
            for src in &events {
                e.clone_from(src);
                decode(&mut e, &mut spare);
                hits += set.matches(&e, &mut scratch).len();
            }
        }
        let each = start.elapsed().as_nanos() as f64 / (ROUNDS * events.len()) as f64;
        println!(
            "{} rules running of {}: loaded in {loaded:.0?}, {each:.0} ns per event, {hits} matches",
            set.running(),
            set.infos().len(),
        );
    }
}
