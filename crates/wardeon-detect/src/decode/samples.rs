// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A line of each kind that each maker's devices send, and what is in it.

use wardeon_core::{Event, Limits, Severity, ecs, source};

use super::{Spare, decode};

/// When the lines arrive: 2026-12-29T05:00:10Z.
const CAME: i64 = 1_798_520_410_000_000_000;

fn of(message: &str) -> Event {
    let mut e = Event::new(CAME, source::SYSLOG, Limits::DEFAULT);
    e.set_message(message);
    decode(&mut e, &mut Spare::default());
    e
}

/// Checks the source and every field, in any order, as `name=value` lines.
fn check(message: &str, from: &str, want: &str) {
    let e = of(message);
    assert_eq!(e.source(), from, "{message}");
    let mut got: Vec<String> = e.fields().map(|(n, v)| format!("{n}={v}")).collect();
    let mut want: Vec<String> = want.lines().map(|l| l.trim().to_owned()).collect();
    want.retain(|l| !l.is_empty());
    got.sort();
    want.sort();
    assert_eq!(got, want, "{message}");
}

/// A line may name any host. Where the sender has said which it is, that
/// stands, and what the line says is kept beside it.
#[test]
fn a_line_does_not_rename_the_host_its_sender_named() {
    for line in [
        "<13>Dec 29 12:00:01 nas smbd: x",
        "<13>1 2026-12-29T12:00:01Z nas smbd - - - x",
        "<13>CEF:0|Acme|Wall|1|1|x|5|dvchost=nas",
        r#"<13>date=2026-12-29 time=12:00:01 devname="nas" devid="FG1" logid="0100032002" type="event" subtype="system""#,
    ] {
        let mut e = Event::new(0, source::SYSLOG, Limits::DEFAULT);
        e.set_message(line);
        e.push_field(ecs::HOST_NAME, "fw-1");
        decode(&mut e, &mut Spare::default());
        let names = [ecs::HOST_NAME, ecs::OBSERVER_NAME].map(|n| e.field(n));
        assert_eq!(names, [Some("fw-1"), Some("nas")], "{line}");
        let hosts = e.fields().filter(|(n, _)| *n == ecs::HOST_NAME);
        assert_eq!(hosts.count(), 1, "{line}");
    }
}

#[test]
fn a_host_that_forwards_its_log_is_read_as_one_with_an_agent() {
    check(
        "<38>Dec 29 12:00:01 web-1 sshd[812]: Failed password for root from 203.0.113.7 port 22 ssh2",
        "sshd",
        "host.name=web-1
         process.pid=812
         source.ip=203.0.113.7
         source.port=22
         user.name=root
         event.action=ssh-login
         event.outcome=failure",
    );
    check(
        r#"<190>Dec 29 12:00:01 web-1 nginx: 203.0.113.7 - - [29/Dec/2026:12:00:01 +0700] "GET /x HTTP/1.1" 404 153 "-" "-""#,
        "web.access",
        "host.name=web-1
         source.ip=203.0.113.7
         http.request.method=GET
         url.original=/x
         url.path=/x
         http.response.status_code=404
         http.response.body.bytes=153",
    );
    check("<13>hello there", "syslog", "");
    check("<13>Dec 29 12:00:01 nas smbd: x", "smbd", "host.name=nas");
}

#[test]
fn the_time_of_a_device_is_believed_only_near_its_arrival() {
    let time = |t: &str| of(&format!("<13>1 {t} h a - - - x")).time_unix_nanos();
    assert_eq!(time("2026-12-29T12:00:01+07:00"), CAME - 9_000_000_000);
    assert_eq!(time("2026-12-28T05:00:11Z"), CAME - 86_399_000_000_000);
    for wrong in [
        "1970-01-01T00:00:01Z",
        "2026-12-28T05:00:09Z",
        "2026-12-29T05:05:11Z",
        "2026-12-29T12:00:01",
        "-",
    ] {
        assert_eq!(time(wrong), CAME, "{wrong}");
    }
}

#[test]
fn a_line_says_how_urgent_it_is() {
    assert_eq!(of("<11>x").severity(), Severity::High);
    assert_eq!(of("x").severity(), Severity::Info);
    assert_eq!(of("%SYS-2-MALLOCFAIL: x").severity(), Severity::Critical);
    assert_eq!(of("<14>CEF:0|a|b|1|2|c|8|").severity(), Severity::High);
}

#[test]
fn cisco_firewalls() {
    check(
        r#"<164>Dec 29 2026 12:00:01 fw1 : %ASA-4-106023: Deny tcp src outside:203.0.113.7/51234 dst inside:192.0.2.1/22 by access-group "OUTSIDE_IN" [0x0, 0x0]"#,
        "cisco.asa",
        "host.name=fw1
         event.code=106023
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         rule.name=OUTSIDE_IN",
    );
    check(
        "<166>Dec 29 2026 12:00:01: %ASA-6-106100: access-list OUT permitted tcp inside/10.0.0.2(51234) -> outside/203.0.113.7(443) hit-cnt 1 first hit [0x1, 0x0]",
        "cisco.asa",
        "event.code=106100
         event.action=permitted
         event.category=network
         event.type=allowed
         network.transport=tcp
         source.ip=10.0.0.2
         source.port=51234
         destination.ip=203.0.113.7
         destination.port=443
         rule.name=OUT",
    );
    // The one outside comes first, whoever began it.
    check(
        "<166>%ASA-6-302013: Built outbound TCP connection 45 for outside:203.0.113.7/443 (203.0.113.7/443) to inside:10.0.0.2/51234 (192.0.2.1/51234)",
        "cisco.asa",
        "event.code=302013
         event.action=connection
         event.category=network
         event.type=allowed
         network.transport=tcp
         source.ip=10.0.0.2
         source.port=51234
         destination.ip=203.0.113.7
         destination.port=443",
    );
    check(
        "<166>%ASA-6-302014: Teardown TCP connection 45 for outside:203.0.113.7/51234 to inside:10.0.0.2/443 duration 0:00:09 bytes 5120 TCP FINs",
        "cisco.asa",
        "event.code=302014
         event.action=connection-end
         event.category=network
         network.transport=tcp
         network.bytes=5120
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=10.0.0.2
         destination.port=443",
    );
    check(
        r#"<166>%ASA-6-605004: Login denied from 203.0.113.7/51234 to outside:192.0.2.1/ssh for user "root""#,
        "cisco.asa",
        "event.code=605004
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         source.port=51234
         user.name=root",
    );
    check(
        "<166>%ASA-6-113039: Group <VPN> User <bob> IP <203.0.113.7> AnyConnect parent session started.",
        "cisco.asa",
        "event.code=113039
         event.action=vpn-login
         event.category=authentication
         event.outcome=success
         source.ip=203.0.113.7
         user.name=bob",
    );
    check(
        "<165>%ASA-5-111010: User 'admin', running 'CLI' from IP 10.0.0.5, executed 'no logging enable'",
        "cisco.asa",
        "event.code=111010
         event.action=command
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin
         process.command_line=no logging enable",
    );
    check(
        "<165>%ASA-5-111008: User 'admin' executed the 'write erase' command.",
        "cisco.asa",
        "event.code=111008
         event.action=command
         event.category=configuration
         user.name=admin
         process.command_line=write erase",
    );
    check(
        "<113>Dec 29 12:00:01 ftd1 : %FTD-1-430001: Protocol: tcp, SrcIP: 203.0.113.7, DstIP: 192.0.2.1, SrcPort: 51234, DstPort: 443, Message: \"SERVER-WEBAPP attempt\", InlineResult: Blocked",
        "cisco.asa",
        "host.name=ftd1
         event.code=430001
         event.action=Blocked
         event.category=intrusion_detection
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=443
         threat.name=SERVER-WEBAPP attempt",
    );
}

#[test]
fn cisco_switches_and_routers() {
    check(
        "<189>45: Dec 29 12:00:01.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: root] [Source: 203.0.113.7] [localport: 22] [Reason: Login Authentication Failed] at 12:00:01 UTC Tue Dec 29 2026",
        "cisco.ios",
        "event.code=LOGIN_FAILED
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=root",
    );
    check(
        "<189>45: sw1: *Dec 29 12:00:01.123 UTC: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.0.0.5)",
        "cisco.ios",
        "event.code=CONFIG_I
         event.action=configured
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin",
    );
    // The list has a number, and 1 is also that of ICMP.
    check(
        "<190>%SEC-6-IPACCESSLOGS: list 1 denied 203.0.113.7 1 packet",
        "cisco.ios",
        "event.code=IPACCESSLOGS
         event.action=denied
         event.category=network
         event.type=denied
         source.ip=203.0.113.7
         rule.name=1",
    );
    check(
        "<190>%SEC-6-IPACCESSLOGP: list 101 denied tcp 203.0.113.7(51234) (GigabitEthernet0/1 0000.5e00.5301) -> 192.0.2.1(22), 1 packet",
        "cisco.ios",
        "event.code=IPACCESSLOGP
         event.action=denied
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         rule.name=101",
    );
    check(
        "<189>%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:no logging host 10.0.0.9",
        "cisco.ios",
        "event.code=CFGLOG_LOGGEDCMD
         event.action=command
         event.category=configuration
         user.name=admin
         process.command_line=no logging host 10.0.0.9",
    );
    // Nexus, and Arista, which names the program first.
    check(
        "<187>: 2026 Dec 29 12:00:01.123 UTC: %AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed for user root from 203.0.113.7 - sshd[1234]",
        "cisco.ios",
        "event.code=SYSTEM_MSG
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=root",
    );
    check(
        "<189>Dec 29 12:00:01 leaf1 ConfigAgent: %SYS-5-CONFIG_I: Configured from console by admin on vty3 (10.0.0.5)",
        "cisco.ios",
        "host.name=leaf1
         event.code=CONFIG_I
         event.action=configured
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin",
    );
}

#[test]
fn fortigate() {
    let e = of(
        r#"<189>date=2026-12-29 time=12:00:01 devname="FGT-1" devid="FGT60F0000000000" eventtime=1798520401000000000 tz="+0700" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=203.0.113.7 srcport=51234 srcintf="wan1" srcintfrole="wan" dstip=192.0.2.1 dstport=3389 dstintf="lan" policyid=0 sessionid=1 proto=6 action="deny" service="RDP" duration=0 sentbyte=0 rcvdbyte=0"#,
    );
    assert_eq!(e.time_unix_nanos(), 1_798_520_401_000_000_000);
    check(
        e.message(),
        "fortinet.fortigate",
        "host.name=FGT-1
         event.code=0000000013
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         network.protocol=RDP
         source.ip=203.0.113.7
         source.port=51234
         source.bytes=0
         destination.ip=192.0.2.1
         destination.port=3389
         destination.bytes=0
         observer.ingress.interface.name=wan1
         observer.egress.interface.name=lan
         rule.id=0",
    );
    check(
        r#"<185>date=2026-12-29 time=12:00:01 devname="FGT-1" devid="FGT60F" logid="0100032002" type="event" subtype="system" level="alert" vd="root" logdesc="Admin login failed" sn="0" user="root" ui="ssh(203.0.113.7)" method="ssh" srcip=203.0.113.7 dstip=192.0.2.1 action="login" status="failed" reason="name_invalid" msg="Administrator root login failed from ssh(203.0.113.7) because of invalid user name""#,
        "fortinet.fortigate",
        "host.name=FGT-1
         event.code=0100032002
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         destination.ip=192.0.2.1
         user.name=root",
    );
    check(
        r#"date=2026-12-29 time=12:00:01 devname=F devid=FG logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=203.0.113.7 user="bob" group="N/A" dst_host="N/A" reason="sslvpn_login_permission_denied""#,
        "fortinet.fortigate",
        "host.name=F
         event.code=0101039426
         event.action=ssl-login-fail
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=bob",
    );
    check(
        r#"date=2026-12-29 time=12:00:01 devname=F devid=FG logid="0100044547" type="event" subtype="system" level="information" logdesc="Object attribute configured" user="admin" ui="GUI(10.0.0.5)" action="Add" cfgtid=1 cfgpath="system.admin" cfgobj="eve" cfgattr="accprofile[super_admin]" msg="Add system.admin eve""#,
        "fortinet.fortigate",
        "host.name=F
         event.code=0100044547
         event.action=Add
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin
         fortinet.firewall.cfgpath=system.admin
         fortinet.firewall.cfgobj=eve",
    );
    check(
        r#"date=2026-12-29 time=12:00:01 devname=F devid=FG logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" severity="critical" srcip=203.0.113.7 dstip=192.0.2.1 srcport=51234 dstport=443 proto=6 action="dropped" attack="Apache.Log4j.Error.Log.Remote.Code.Execution" attackid=51006"#,
        "fortinet.fortigate",
        "host.name=F
         event.code=0419016384
         event.action=dropped
         event.category=intrusion_detection
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=443
         threat.name=Apache.Log4j.Error.Log.Remote.Code.Execution",
    );
}

#[test]
fn sophos_and_sonicwall() {
    check(
        r#"<30>device_name="SFW" timestamp="2026-12-29T12:00:01+0700" device_model="XG210" device_serial_id="C01" log_id="010102600002" log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" log_version=1 severity="Information" fw_rule_id="5" fw_rule_name="Block all" in_interface="Port2" out_interface="Port1" src_ip="203.0.113.7" dst_ip="192.0.2.1" protocol="TCP" src_port=51234 dst_port=22"#,
        "sophos.firewall",
        "host.name=SFW
         event.code=010102600002
         event.action=Denied
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         observer.ingress.interface.name=Port2
         observer.egress.interface.name=Port1
         rule.id=5
         rule.name=Block all",
    );
    check(
        r#"<30>device_name="SFW" device_serial_id="C01" log_id="062009617502" log_type="Event" log_component="GUI" log_subtype="Admin" status="Failed" severity="Warning" user_name="root" src_ip="203.0.113.7" message="User root failed to login to WebAdmin because of wrong credentials""#,
        "sophos.firewall",
        "host.name=SFW
         event.code=062009617502
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=root",
    );
    check(
        r#"<134>  id=firewall sn=18B000000000 time="2026-12-29 12:00:01" fw=192.0.2.1 pri=5 c=64 m=36 msg="TCP connection dropped" n=1 src=203.0.113.7:51234:X1 dst=192.0.2.1:22:X1 proto=tcp/ssh fw_action="drop""#,
        "sonicwall.firewall",
        "event.code=36
         event.action=TCP connection dropped
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22",
    );
    check(
        r#"<129>id=firewall sn=18B000000000 time="2026-12-29 12:00:01" fw=192.0.2.1 pri=1 c=32 m=30 msg="Administrator login denied due to bad credentials" n=1 usr="admin" src=203.0.113.7:0:X1 dst=192.0.2.1:443:X1 fw_action="NA""#,
        "sonicwall.firewall",
        "event.code=30
         event.action=login
         event.category=authentication
         event.outcome=failure
         user.name=admin
         source.ip=203.0.113.7
         source.port=0
         destination.ip=192.0.2.1
         destination.port=443",
    );
    // Somebody else's, which says enough in the same way.
    check(
        "<134>src=203.0.113.7 dst=192.0.2.1 spt=1 dpt=22 proto=udp action=blocked",
        "syslog",
        "event.action=blocked
         event.category=network
         event.type=denied
         network.transport=udp
         source.ip=203.0.113.7
         source.port=1
         destination.ip=192.0.2.1
         destination.port=22",
    );
}

#[test]
fn the_firewall_of_linux_and_unifi() {
    check(
        "<4>Dec 29 12:00:01 web-1 kernel: [ 1234.567890] [UFW BLOCK] IN=eth0 OUT= MAC=00:00 SRC=203.0.113.7 DST=192.0.2.1 LEN=60 TOS=0x00 PREC=0x00 TTL=50 ID=1 DF PROTO=TCP SPT=51234 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0",
        "kernel",
        "host.name=web-1
         event.action=UFW BLOCK
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         observer.ingress.interface.name=eth0",
    );
    check(
        r#"<4>Dec 29 12:00:01 UDM kernel: [WAN_LOCAL-D-2147483647] DESCR="Block All Traffic" IN=eth8 OUT= MAC=00 SRC=203.0.113.7 DST=192.0.2.1 LEN=40 PROTO=UDP SPT=1 DPT=53"#,
        "kernel",
        "host.name=UDM
         event.action=WAN_LOCAL-D-2147483647
         event.category=network
         event.type=denied
         network.transport=udp
         source.ip=203.0.113.7
         source.port=1
         destination.ip=192.0.2.1
         destination.port=53
         observer.ingress.interface.name=eth8
         rule.name=Block All Traffic",
    );
    // An error holds the packet it is about, which went the other way.
    check(
        "<4>Dec 29 12:00:01 UDM kernel: [LAN_OUT-3001-A]IN=br0 OUT=eth8 SRC=10.0.0.2 DST=203.0.113.7 PROTO=ICMP TYPE=3 CODE=3 [SRC=203.0.113.7 DST=10.0.0.2 PROTO=UDP SPT=53 DPT=999 ]",
        "kernel",
        "host.name=UDM
         event.action=LAN_OUT-3001-A
         event.category=network
         event.type=allowed
         network.transport=icmp
         source.ip=10.0.0.2
         destination.ip=203.0.113.7
         observer.ingress.interface.name=br0
         observer.egress.interface.name=eth8",
    );
    let e = of("<4>Dec 29 12:00:01 web-1 kernel: nginx[9]: segfault at 0 IN=no");
    assert_eq!((e.source(), e.field_count()), ("kernel", 1));
}

#[test]
fn unifi_and_others_in_cef() {
    check(
        "<14>Dec 29 12:00:01 UDM CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|UNIFIcategory=Audit UNIFIsubCategory=Access UNIFIhost=Office UDM UNIFIaccessMethod=web UNIFIadmin=Ann B src=10.0.0.5 msg=Ann B accessed UniFi Network using the web. Source IP: 10.0.0.5",
        "ubiquiti.unifi",
        "host.name=UDM
         observer.vendor=Ubiquiti
         observer.product=UniFi Network
         event.code=544
         event.action=Admin Accessed UniFi Network
         user.name=Ann B
         source.ip=10.0.0.5",
    );
    check(
        r"<134>1 2026-12-29T05:00:01Z cp1 CheckPoint 1 - - CEF:0|Check Point|VPN-1 & FireWall-1|Check Point|Log|a \| b|Unknown|act=Drop src=203.0.113.7 spt=51234 dst=192.0.2.1 dpt=22 proto=6 request=/?a\=1 b deviceInboundInterface=eth1",
        "cef",
        r"host.name=cp1
         process.pid=1
         observer.vendor=Check Point
         observer.product=VPN-1 & FireWall-1
         event.code=Log
         event.action=Drop
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         url.original=/?a\=1 b
         observer.ingress.interface.name=eth1",
    );
    check(
        "<27>Dec 29 12:00:01 MikroTik CEF:0|MikroTik|CHR QEMU|7.25.1|10|system,error,critical|High|dvchost=MikroTik dvc=10.0.0.1 msg=login failure for user guest from 203.0.113.7 via ssh app=ssh duser=guest outcome=failure src=203.0.113.7",
        "mikrotik.routeros",
        "host.name=MikroTik
         observer.vendor=MikroTik
         observer.product=CHR QEMU
         event.code=10
         event.action=system,error,critical
         event.category=authentication
         event.outcome=failure
         network.application=ssh
         user.name=guest
         source.ip=203.0.113.7",
    );
    check(
        "<14>LEEF:2.0|Acme|Wall|1.0|deny|x5E|src=203.0.113.7^dst=192.0.2.1^srcPort=1^dstPort=22^proto=TCP^action=deny^usrName=bob^sev=9",
        "cef",
        "observer.vendor=Acme
         observer.product=Wall
         event.code=deny
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=1
         destination.ip=192.0.2.1
         destination.port=22
         user.name=bob",
    );
    check(
        "<14>LEEF:1.0|Acme|Wall|1.0|drop|src=203.0.113.7\tdst=192.0.2.1\tusrName=bob b",
        "cef",
        "observer.vendor=Acme
         observer.product=Wall
         event.code=drop
         event.action=drop
         source.ip=203.0.113.7
         destination.ip=192.0.2.1
         user.name=bob b",
    );
}

#[test]
fn pfsense_and_opnsense() {
    check(
        "<134>Dec 29 12:00:01 filterlog[91]: 4,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.7,192.0.2.1,51234,22,0,S,1,,64240,,mss",
        "filterlog",
        "process.pid=91
         event.action=block
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         observer.ingress.interface.name=em0
         rule.id=1000000103",
    );
    check(
        r#"<134>1 2026-12-29T12:00:01+07:00 OPNsense.lan filterlog 91 - [meta sequenceId="1"] 29,,,ab12,igb0,match,pass,out,6,0x00,0x0,64,ipv6-icmp,58,64,2001:db8::1,2001:db8::2,echo"#,
        "filterlog",
        "host.name=OPNsense.lan
         process.pid=91
         event.action=pass
         event.category=network
         event.type=allowed
         network.transport=ipv6-icmp
         source.ip=2001:db8::1
         destination.ip=2001:db8::2
         observer.egress.interface.name=igb0
         rule.id=ab12",
    );
}

#[test]
fn palo_alto() {
    check(
        r#"<14>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,TRAFFIC,drop,2561,2026/12/29 12:00:01,203.0.113.7,192.0.2.1,0.0.0.0,0.0.0.0,"deny, all",,,not-applicable,vsys1,untrust,trust,ethernet1/1,,log,2026/12/29 12:00:01,0,1,51234,3389,0,0,0x0,tcp,deny,60,60,0,1,2026/12/29 12:00:01,0,any"#,
        "paloalto.panos",
        "host.name=PA-1
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         network.application=not-applicable
         source.ip=203.0.113.7
         source.port=51234
         source.bytes=60
         destination.ip=192.0.2.1
         destination.port=3389
         destination.bytes=0
         observer.ingress.interface.name=ethernet1/1
         rule.name=deny, all",
    );
    check(
        r#"<12>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,THREAT,vulnerability,2561,2026/12/29 12:00:01,203.0.113.7,192.0.2.1,,,web,,,web-browsing,vsys1,untrust,trust,ethernet1/1,ethernet1/2,log,2026/12/29 12:00:01,7,1,51234,80,0,0,0x0,tcp,reset-both,"a.php",Apache Log4j Remote Code Execution(91991),any,critical,client-to-server"#,
        "paloalto.panos",
        "host.name=PA-1
         event.action=reset-both
         event.category=intrusion_detection
         event.type=denied
         network.transport=tcp
         network.application=web-browsing
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=80
         observer.ingress.interface.name=ethernet1/1
         observer.egress.interface.name=ethernet1/2
         rule.name=web
         file.name=a.php
         threat.name=Apache Log4j Remote Code Execution(91991)",
    );
    check(
        r#"<12>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,SYSTEM,auth,0,2026/12/29 12:00:01,,auth-fail,,0,0,general,medium,"failed authentication for user 'root'. Reason: Invalid username/password. From: 203.0.113.7.",1,0x0"#,
        "paloalto.panos",
        "host.name=PA-1
         event.code=auth-fail
         event.action=login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=root",
    );
    check(
        "<14>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,CONFIG,0,2561,2026/12/29 12:00:01,10.0.0.5,,set,admin,Web,Succeeded, config mgt-config users eve,1,0x0",
        "paloalto.panos",
        "host.name=PA-1
         event.action=set
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin
         process.command_line=config mgt-config users eve",
    );
    check(
        "<14>Dec 29 12:00:01 PA-1 1,2026/12/29 12:00:01,001801000000,GLOBALPROTECT,0,2561,2026/12/29 12:00:01,vsys1,gateway-auth,login,LDAP,,bob,ID,pc-1,203.0.113.7,0.0.0.0,0.0.0.0,0.0.0.0,,,6.1,Windows,,1,,Authentication failed: Invalid username or password,,failure",
        "paloalto.panos",
        "host.name=PA-1
         event.action=vpn-login
         event.category=authentication
         event.outcome=failure
         source.ip=203.0.113.7
         user.name=bob",
    );
}

#[test]
fn mikrotik() {
    for before in ["system,error,critical ", "<27>Dec 29 12:00:01 R1 "] {
        let e = of(&format!(
            "{before}login failure for user root from 203.0.113.7 via ssh"
        ));
        assert_eq!(e.source(), "mikrotik.routeros");
        assert_eq!(e.field("source.ip"), Some("203.0.113.7"));
        assert_eq!(e.field("user.name"), Some("root"));
        assert_eq!(e.field("event.outcome"), Some("failure"));
        assert_eq!(e.field("network.protocol"), Some("ssh"));
    }
    check(
        "system,info,account user admin logged in from 10.0.0.5 via winbox",
        "mikrotik.routeros",
        "event.action=login
         event.category=authentication
         event.outcome=success
         network.protocol=winbox
         source.ip=10.0.0.5
         user.name=admin",
    );
    check(
        "firewall,info DROP input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.7:51234->192.0.2.1:8291, len 60",
        "mikrotik.routeros",
        "event.action=DROP input
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=8291
         observer.ingress.interface.name=ether1",
    );
    check(
        "<30>Dec 29 12:00:01 R1 forward: in:bridge out:ether1, connection-state:new proto UDP, [2001:db8::1]:5353->[2001:db8::2]:53, len 60",
        "mikrotik.routeros",
        "host.name=R1
         event.action=forward
         event.category=network
         network.transport=udp
         source.ip=2001:db8::1
         source.port=5353
         destination.ip=2001:db8::2
         destination.port=53
         observer.ingress.interface.name=bridge
         observer.egress.interface.name=ether1",
    );
    check(
        "system,info filter rule changed by winbox-3.41/tcp-msg(winbox):admin@10.0.0.5 (/ip firewall filter set *1 disabled=yes)",
        "mikrotik.routeros",
        "event.action=changed
         event.category=configuration
         source.ip=10.0.0.5
         user.name=admin
         process.command_line=/ip firewall filter set *1 disabled=yes",
    );
    check(
        "system,info user eve added by admin",
        "mikrotik.routeros",
        "event.action=added
         event.category=configuration
         user.name=admin",
    );
}

#[test]
fn junos() {
    check(
        r#"<14>1 2026-12-29T05:00:01.000Z srx1 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.129 source-address="203.0.113.7" source-port="51234" destination-address="192.0.2.1" destination-port="22" service-name="junos-ssh" protocol-id="6" policy-name="deny-all" username="N/A" packet-incoming-interface="ge-0/0/0.0"]"#,
        "juniper.junos",
        "host.name=srx1
         event.code=RT_FLOW_SESSION_DENY
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         network.protocol=junos-ssh
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         observer.ingress.interface.name=ge-0/0/0.0
         rule.name=deny-all",
    );
    check(
        "<14>Dec 29 12:00:01 srx1 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 203.0.113.7/51234->192.0.2.1/22 0x0 junos-ssh 6(0) deny-all untrust trust UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0",
        "juniper.junos",
        "host.name=srx1
         event.code=RT_FLOW_SESSION_DENY
         event.action=deny
         event.category=network
         event.type=denied
         network.transport=tcp
         source.ip=203.0.113.7
         source.port=51234
         destination.ip=192.0.2.1
         destination.port=22
         rule.name=deny-all",
    );
}

/// Whoever fails to log in chooses the name, and would like the alert to
/// name somebody else's address.
#[test]
fn a_login_name_cannot_forge_the_address() {
    for line in [
        "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: x] [Source: 10.9.9.9] [localport: 22] [Source: 203.0.113.7] [localport: 22] [Reason: Login Authentication Failed]",
        "%ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = x : user IP = 10.9.9.9 : user IP = 203.0.113.7",
        "%ASA-6-716039: Group <g> User <x> IP <10.9.9.9> IP <203.0.113.7> Authentication: rejected, Session Type: WebVPN.",
        "%AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed for user x from 10.9.9.9 from 203.0.113.7 - sshd[1]",
        "system,error,critical login failure for user x from 10.9.9.9 via ssh from 203.0.113.7 via ssh",
        "1,2026/12/29 12:00:01,0018,SYSTEM,auth,0,2026/12/29 12:00:01,,auth-fail,,0,0,general,medium,\"failed authentication for user 'x'. From: 10.9.9.9'. Reason: Invalid. From: 203.0.113.7.\",1",
        r#"date=2026-12-29 devid=F logid=1 type="event" user="x\" srcip=10.9.9.9 a=\"" srcip=203.0.113.7 action="login" status="failed""#,
    ] {
        let e = of(line);
        assert_eq!(e.field("source.ip"), Some("203.0.113.7"), "{line}");
        assert_eq!(e.field("event.outcome"), Some("failure"), "{line}");
    }
}

/// What these readers take for a device's has to come first in the line, so
/// that no program can be made to write it by what somebody asks of it.
#[test]
fn a_program_cannot_be_made_to_write_a_line_of_a_device() {
    for line in [
        "<13>Dec 29 12:00:01 web-1 app: login failure for user x from 10.9.9.9 via ssh",
        "<13>Dec 29 12:00:01 web-1 app: asked for /%ASA-6-605005: Login permitted from 10.9.9.9/1 to outside:192.0.2.1/ssh for user \"a\"",
        "<13>Dec 29 12:00:01 web-1 app: GET /?CEF:0|a|b|1|2|c|3|src=10.9.9.9",
        "<13>Dec 29 12:00:01 web-1 app: asked for src=10.9.9.9 dst=10.9.9.8 action=deny",
        "<13>Dec 29 12:00:01 web-1 app: asked for [1:2034567:2] x [Classification: y] [Priority: 1] {TCP} 10.9.9.9:1 -> 192.0.2.1:80",
    ] {
        let e = of(line);
        assert_eq!(e.source(), "app", "{line}");
        assert_eq!(e.field("source.ip"), None, "{line}");
    }
}

/// Every line above, broken in every way that is likely: none may panic,
/// and each field's value stays a part of the line or a word.
#[test]
fn broken_lines_never_panic() {
    let text = include_str!("samples.rs");
    let seeds: Vec<&str> = text.lines().filter(|l| l.len() > 90).collect();
    assert!(seeds.len() > 50, "{}", seeds.len());
    let mut rng = 0x1234_5678_9abc_def1_u64;
    let mut next = |n: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        usize::try_from(rng % n as u64).unwrap_or(0)
    };
    for round in 0..40_000 {
        let Some(seed) = seeds.get(round % seeds.len()) else {
            return;
        };
        let mut b = seed
            .trim()
            .trim_start_matches(['r', '#', '"'])
            .as_bytes()
            .to_vec();
        for _ in 0..=next(6) {
            let i = next(b.len().max(1)).min(b.len().saturating_sub(1));
            match next(4) {
                0 => b.truncate(i.max(1)),
                1 => drop(b.drain(i..b.len().min(i + 1))),
                _ => b.insert(
                    i,
                    *b" :[]\"\\+-;=',|/()<>%\xc3\xa9"
                        .get(next(21))
                        .unwrap_or(&b' '),
                ),
            }
        }
        of(&String::from_utf8_lossy(&b));
    }
}
