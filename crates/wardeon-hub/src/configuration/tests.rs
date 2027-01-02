// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT
//! What comes of each check, and what is told when a host changes.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::time::Duration;

use wardeon_core::wire::decode_event;

use super::*;
use crate::proto::wardeon::v1::{InventoryPart, Setting, System};
use crate::testing::Dir;
use CheckState::{
    Accepted as Lived, Failed as Fails, NotApplicable, Passed as Passes, Unknown as Unsure,
};
use kinetio_http::protobuf::Message as _;

const NOW: i64 = 1_800_000_000_000_000_000;

/// Settings as a person writes them: a name, a value, and after `@` the file
/// and after `:` for whom. A value of `?` could not be read.
fn host(lines: &str) -> Inventory {
    let one = |l: &str| {
        let (l, only) = l.split_once(" : ").unwrap_or((l, ""));
        let (l, file) = l.split_once(" @ ").unwrap_or((l, ""));
        let (name, value) = l.split_once(" = ").unwrap();
        let unread = value == "?";
        Setting {
            name: name.into(),
            value: if unread { "" } else { value }.into(),
            file: file.into(),
            only: only.into(),
            unread,
        }
    };
    let lines = lines.lines().map(str::trim).filter(|l| !l.is_empty());
    Inventory {
        told_unix_nanos: NOW,
        settings: lines.map(one).collect(),
        ..Inventory::default()
    }
}

fn one(text: &str) -> Check {
    let (mut good, bad) = check::read(text);
    assert_eq!(bad, Vec::<String>::new());
    assert_eq!(good.len(), 1);
    good.remove(0)
}

/// A check that expects `what` of a host.
fn expects(what: &str) -> Check {
    one(&format!(
        "id: c\ntitle: T\narea: A\nlevel: high\nwhy: W\nfix: F\napplies: [linux.there]\nexpect:\n  - {what}\n"
    ))
}

fn state(c: &Check, lines: &str) -> CheckState {
    let host = host(&format!("linux.there = yes\n{lines}"));
    c.judge(&Told::new(&host)).state
}

/// All is as it should be, as far as a check asks.
const GOOD: &str = "
    linux.there = yes
    wardeon.integrity = on
    sshd.there = yes
    sshd.permitrootlogin = no @ /etc/ssh/sshd_config
    sshd.passwordauthentication = no
    sshd.kbdinteractiveauthentication = no
    sshd.ciphers = chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
    sshd.logingracetime = 1m
    file.ssh.mode = 0600 @ /etc/ssh/sshd_config
    file.ssh.owner = root
    file.ssh-keys.mode = 0640
    file.ssh-keys.owner = root
    file.ssh-keys.group = ssh_keys
    file.ssh-logins.mode = 0700 : ann
    file.home.mode = 0750 : ann
    sudo.there = yes
    file.sudo.mode = 0440
    file.sudo.owner = root
    pam.there = yes
    su.limited = pam_wheel
    account.password-kept = yescrypt : ann
    password.quality = pam_pwquality
    password.quality.minlen = 14
    login.lockout = pam_faillock
    file.accounts.mode = 0644
    file.accounts.owner = root
    file.passwords.mode = 0640
    file.passwords.owner = root
    file.passwords.group = shadow
    file.cron.mode = 0755
    file.cron.owner = root
    file.start.mode = 0600
    file.start.owner = root
    mount.shm = rw,nosuid,nodev
    mount.tmp = rw,nosuid,nodev,size=1048576k
    mount.var-tmp = rw,nodev,nosuid
    sysctl.kernel.randomize_va_space = 2
    sysctl.fs.protected_symlinks = 1
    sysctl.fs.protected_hardlinks = 1
    sysctl.fs.protected_fifos = 1
    sysctl.fs.protected_regular = 2
    sysctl.fs.suid_dumpable = 2
    sysctl.kernel.dmesg_restrict = 1
    sysctl.kernel.kptr_restrict = 2
    sysctl.kernel.unprivileged_bpf_disabled = 2
    sysctl.kernel.yama.ptrace_scope = 1
    kernel.secure-boot = on
    module.dccp = blocked
    sysctl.net.ipv4.conf.all.accept_redirects = 0
    sysctl.net.ipv4.conf.all.accept_source_route = 0
    sysctl.net.ipv4.conf.all.send_redirects = 0
    sysctl.net.ipv4.conf.all.rp_filter = 0
    sysctl.net.ipv4.conf.default.rp_filter = 2
    sysctl.net.ipv4.tcp_syncookies = 1
    sysctl.net.ipv4.icmp_echo_ignore_broadcasts = 1
    systemd.there = yes
    service.firewall = nftables.service
    service.updates = unattended-upgrades
    service.confinement = apparmor
    service.clock = chrony.service
    service.logs = systemd-journald
    service.audit = auditd.service
";

/// Each check has something to find here.
const BAD: &str = "
    linux.there = yes
    wardeon.integrity = off
    sshd.there = yes
    sshd.permitrootlogin = yes
    sshd.permitemptypasswords = yes : User deploy
    sshd.hostbasedauthentication = yes
    sshd.permituserenvironment = yes
    sshd.strictmodes = no
    sshd.macs = hmac-sha2-256,hmac-md5
    sshd.maxauthtries = 20
    sshd.logingracetime = 0
    sshd.loglevel = QUIET
    sshd.x11forwarding = yes
    sshd.gatewayports = clientspecified
    sshd.usepam = yes
    file.ssh.mode = 0664
    file.ssh-keys.mode = 0644
    file.ssh-logins.mode = 0775 : ann
    file.home.mode = 0755 : ann
    file.home.another-owner = bob : ann
    sudo.there = yes
    sudo.no-password = yes : deploy
    file.sudo.mode = 0666
    pam.there = yes
    account.root-too = yes : backup
    account.no-password = yes : guest
    account.password-for-all = yes : old
    account.password-kept = md5 : old
    account.same-id = yes : twin
    login.lockout.deny = 0
    file.accounts.mode = 0666
    file.passwords.mode = 0644
    file.cron.mode = 0777
    file.start.mode = 0666
    file.trusted-hosts.owner = root
    mount.shm = rw,nosuid
    mount.tmp = rw
    mount.var-tmp = rw,nodev
    sysctl.kernel.randomize_va_space = 1
    sysctl.fs.protected_symlinks = 0
    sysctl.fs.protected_fifos = 0
    sysctl.fs.suid_dumpable = 1
    sysctl.kernel.dmesg_restrict = 0
    sysctl.kernel.kptr_restrict = 0
    sysctl.kernel.unprivileged_bpf_disabled = 0
    sysctl.kernel.yama.ptrace_scope = 0
    kernel.mitigations = off
    kernel.secure-boot = off
    module.dccp = can be loaded
    module.usb-storage = loaded
    sysctl.net.ipv4.conf.all.accept_redirects = 1
    sysctl.net.ipv4.conf.all.accept_source_route = 1
    sysctl.net.ipv4.conf.all.send_redirects = 1
    sysctl.net.ipv4.conf.all.rp_filter = 0
    sysctl.net.ipv4.conf.default.rp_filter = 0
    sysctl.net.ipv4.tcp_syncookies = 0
    sysctl.net.ipv4.icmp_echo_ignore_broadcasts = 0
    systemd.there = yes
    service.confinement = selinux, which only watches
    server.open = telnet
";

/// The same of a host with Windows.
const GOOD_WINDOWS: &str = r"
    windows.there = yes
    windows.role = domain controller
    smb.server.1 = 0
    smb.client.1 = 0
    smb.server.signs = 1
    smb.client.signs = 1
    smb.client.guests = 0
    lsa.lm-level = 5
    lsa.protected = 2
    lsa.restrict-anonymous = 1
    password.length = 14
    login.lockout.deny = 10
    screen.locks-after = 900
    rdp.there = yes
    names.llmnr = 0
    service.firewall = MpsSvc
    firewall.domain = 1
    service.antivirus = WinDefend
    defender.guards-itself = yes
    defender.left-out.path = C:\Program Files\App\data
    defender.left-out.extension = mdf
    service.updates = wuauserv
    ldap.signs = 2
    autorun.off-for = 255
    kernel.secure-boot = on
    service.clock = W32Time
    powershell.scripts-recorded = 1
    service.sysmon = Sysmon64
";

const BAD_WINDOWS: &str = r"
    windows.there = yes
    windows.role = domain controller
    smb.server.1 = 1
    smb.client.1 = 1
    smb.server.signs = 0
    smb.client.signs = 0
    smb.client.guests = 1
    lsa.lm-level = 2
    lsa.no-lm-hash = 0
    lsa.wdigest = 1
    lsa.protected = 0
    lsa.empty-passwords-here-only = 0
    lsa.restrict-anonymous-accounts = 0
    sign-in.password-for-all = yes
    sign-in.automatic = yes : kiosk
    password.length = 0
    login.lockout.deny = 0
    account.may-have-no-password = yes : ann
    account.guest = yes : Guest
    uac.administrators = 0
    uac.full-rights-from-afar = 1
    installer.always-elevated = 1
    service.without-quotes = C:\Program Files\x.exe : x
    rdp.there = yes
    rdp.sign-in-first = 0
    rdp.security-layer = 0
    winrm.unencrypted = 1
    firewall.public = 0
    firewall.public.blocks = 0
    service.antivirus = WinDefend
    defender.does-not-watch = 1
    defender.guards-itself = no
    defender.left-out.path = C:\Program Files\App\data
    defender.left-out.path = c:\Users\Public
    updates.turned-off = 1
    service.printing = Spooler
    printers.drivers-by-administrators = 0
    ldap.signs = 1
    kernel.secure-boot = off
    server.open = telnet
";

#[test]
fn every_check_passes_where_all_is_well_and_fails_where_nothing_is() {
    let all = load(None).unwrap();
    assert!(all.len() >= 106, "one of them was not read");
    let of = |windows: bool| -> Vec<&Check> {
        let is = |c: &&Check| c.id.starts_with("windows-") == windows;
        all.iter().filter(is).collect()
    };
    let differ = |checks: &[&Check], told: &str, state| {
        let host = host(told);
        let told = Told::new(&host);
        let other = checks.iter().filter(|c| c.judge(&told).state != state);
        other.map(|c| c.id.clone()).collect::<Vec<_>>()
    };
    let none = Vec::<String>::new();
    let (linux, windows) = (of(false), of(true));
    assert_eq!(differ(&linux, GOOD, Passes), none);
    // Whether a password is long enough is only asked where something looks.
    assert_eq!(differ(&linux, BAD, Fails), ["password-length"]);
    let short = host("password.quality = pam_pwquality");
    let length = all.iter().find(|c| c.id == "password-length").unwrap();
    assert_eq!(length.judge(&Told::new(&short)).state, Fails);

    // On a controller nothing prints.
    assert_eq!(
        differ(&windows, GOOD_WINDOWS, Passes),
        ["windows-printer-drivers"]
    );
    let prints = "service.printing = Spooler";
    let prints = differ(&windows, prints, Passes);
    assert!(!prints.contains(&"windows-printer-drivers".to_owned()));
    // Without UAC nobody is asked, and Defender is looked at where it is on.
    assert_eq!(
        differ(&windows, BAD_WINDOWS, Fails),
        ["windows-uac", "windows-antivirus"]
    );
    assert!(["windows-uac", "windows-antivirus"].iter().all(|id| {
        !differ(&windows, "windows.there = yes\nuac.on = 0", Fails).contains(&(*id).to_owned())
    }));

    assert_eq!(differ(&windows, GOOD, NotApplicable), none);
    assert_eq!(differ(&linux, GOOD_WINDOWS, NotApplicable), none);
    // None is about a host of another system.
    let every: Vec<&Check> = all.iter().collect();
    assert_eq!(differ(&every, "", NotApplicable), none);
    for c in &all {
        assert!(!c.controls.is_empty(), "{}", c.id);
        let of_nist = |c: &String| {
            let (family, n) = c.split_once('-').unwrap();
            family.len() == 2 && n.parse::<u8>().is_ok()
        };
        assert!(c.controls.iter().all(of_nist), "{}", c.id);
    }
}

/// The names stand in the documentation too, which the agent's own test
/// compares with what it tells.
#[test]
fn every_setting_a_check_asks_for_is_one_that_an_agent_tells() {
    let doc = include_str!("../../../../doc/checks.md");
    let known: BTreeSet<&str> = { doc.lines() }
        .filter_map(|l| l.strip_prefix("| `")?.split('`').next())
        .collect();
    for c in load(None).unwrap() {
        for s in c.applies.iter().chain(c.expect.iter().flatten()) {
            assert!(
                known.contains(s.setting.as_str()),
                "{}: {}",
                c.id,
                s.setting
            );
        }
    }
}

#[test]
fn a_value_is_compared_as_the_check_says() {
    for (what, right, wrong, neither) in [
        ("is: [no, without-password]", "No", "yes", ""),
        ("is-not: [QUIET]", "INFO", "quiet", ""),
        ("at-most: 120", "2m", "1h30m", "soon"),
        ("at-most: 120", "1m60", "121", "2x"),
        ("at-least: 1", "1", "0", "-"),
        ("at-least: 1, at-most: 9", "9", "0", "99999999999999999999"),
        ("mode: 640", "0640", "0604", "rw"),
        ("mode: 640", "0000", "4640", "9"),
        (
            "has: [nosuid, nodev]",
            "rw,nodev nosuid",
            "rw,nosuid,nodevs",
            "",
        ),
        (
            "lacks: ['-cbc', 3des]",
            "aes256-ctr",
            "aes256-ctr,AES128-CBC",
            "",
        ),
    ] {
        let c = expects(&format!("{{setting: a, {what}}}"));
        assert_eq!(state(&c, &format!("a = {right}")), Passes, "{what}");
        assert_eq!(state(&c, &format!("a = {wrong}")), Fails, "{what}");
        if !neither.is_empty() {
            assert_eq!(state(&c, &format!("a = {neither}")), Unsure, "{what}");
        }
    }
}

#[test]
fn what_is_not_set_is_as_it_is_by_itself() {
    let c = expects("{setting: a, unset: yes, is: [no]}");
    assert_eq!(state(&c, ""), Fails);
    assert_eq!(state(&c, "a = no"), Passes);
    // For one it is right, and for the others nothing is said.
    assert_eq!(state(&c, "a = no : User ann"), Fails);
    let c = expects("{setting: a, unset: no, is: [no]}");
    assert_eq!(state(&c, ""), Passes);
    assert_eq!(state(&c, "a = no\na = yes : User ann"), Fails);
    // Nobody says what then holds.
    assert_eq!(state(&expects("{setting: a, is: [no]}"), ""), Unsure);
    assert_eq!(state(&expects("{setting: a, present: yes}"), ""), Fails);
    assert_eq!(state(&expects("{setting: a, absent: yes}"), ""), Passes);
    assert_eq!(state(&expects("{setting: a, absent: yes}"), "a = x"), Fails);
}

#[test]
fn what_cannot_be_read_is_neither_right_nor_wrong() {
    for c in ["is: [no]", "absent: yes", "present: yes"] {
        let c = expects(&format!("{{setting: a, {c}}}"));
        assert_eq!(state(&c, "a = ?"), Unsure);
    }
    // One that is wrong is, whatever the other may be.
    let c = expects("{setting: a, is: [no]}");
    assert_eq!(state(&c, "a = ?\na = yes"), Fails);
    // What did not fit may be what is wrong.
    let mut told = host("linux.there = yes\na = no");
    told.left_out = 1;
    assert_eq!(c.judge(&Told::new(&told)).state, Unsure);
    told.settings[1].value = "yes".into();
    assert_eq!(c.judge(&Told::new(&told)).state, Fails);
}

#[test]
fn one_of_several_is_enough_where_the_check_says_so() {
    let c = expects("{any: [{setting: a, at-least: 1}, {setting: b, at-least: 1}]}");
    assert_eq!(state(&c, "a = 0\nb = 1"), Passes);
    assert_eq!(state(&c, "a = 0\nb = 0"), Fails);
    assert_eq!(state(&c, "a = 0\nb = ?"), Unsure);
    let told = host("linux.there = yes\na = 0\nb = 0");
    assert_eq!(c.judge(&Told::new(&told)).found.len(), 2);
}

#[test]
fn what_is_wrong_is_told_and_no_more_than_fits() {
    let c = expects("{setting: a, is: [no]}\n  - {setting: b, is: [no]}");
    let told = host("linux.there = yes\na = no\nb = no : ann\nb = yes @ /etc/b : bob");
    let o = c.judge(&Told::new(&told));
    assert_eq!((o.found.len(), o.more), (1, 0));
    assert_eq!((&*o.found[0].only, &*o.found[0].file), ("bob", "/etc/b"));
    let right = host("linux.there = yes\na = no\nb = no");
    assert_eq!(c.judge(&Told::new(&right)).found.len(), 2);
    let mut many = String::from("linux.there = yes\n");
    (0..60).for_each(|i| many.push_str(&format!("b = yes : u{i}\n")));
    let o = c.judge(&Told::new(&host(&many)));
    assert_eq!((o.found.len(), o.more), (50, 10));
}

#[test]
fn a_check_that_makes_no_sense_is_named_and_the_others_are_used() {
    let good = "id: a\ntitle: T\narea: A\nlevel: low\nwhy: W\nfix: F\napplies: [x]\nexpect: [{setting: a, is: b}]\n";
    for (old, new, why) in [
        ("id: a", "id: A b", "an ID is made of"),
        ("title: T\n", "", "has no `title`"),
        ("applies: [x]\n", "", "has no `applies`"),
        ("level: low", "level: info", "the level is"),
        ("level: low", "level: low\ncolour: red", "has no `colour`"),
        ("is: b", "was: b", "there is no `was`"),
        ("setting: a, is: b", "setting: a", "say what the setting"),
        ("setting: a, is: b", "is: b", "name the `setting`"),
        ("is: b", "at-least: many", "a whole number"),
        ("is: b", "mode: 999", "the rights to a file"),
        ("is: b", "absent: no", "is `yes` or left out"),
        ("is: b", "absent: yes, is: b", "has no value to ask for"),
        ("is: b", "present: yes, unset: b", "is never unset"),
        ("is: b", "is: []", "a list of 1 to"),
        ("[{setting: a, is: b}]", "[]", "a list of 1 to"),
        (
            "[{setting: a, is: b}]",
            "[{any: [a], is: b}]",
            "nothing stands beside",
        ),
    ] {
        assert!(good.contains(old), "{old}");
        let bad = good.replacen(old, new, 1);
        let (read, wrong) = check::read(&format!("{bad}---\n{}", good.replace("id: a", "id: b")));
        assert_eq!(read.len(), 1, "{new}");
        assert_eq!(wrong.len(), 1);
        assert!(
            wrong[0].contains(why) && wrong[0].contains("line "),
            "{wrong:?}"
        );
    }
    assert!(check::read("a: [").1[0].contains("line 1"));
    assert!(check::read(&"#".repeat(2 << 20)).1[0].contains("at most"));
}

#[test]
fn the_operators_own_checks_come_in_place_of_those_with_the_same_id() {
    let dir = Dir::new();
    let own = |id: &str| {
        format!(
            "id: {id}\ntitle: Ours\narea: A\nlevel: low\nwhy: W\nfix: F\napplies: [x]\nexpect: [x]\n"
        )
    };
    std::fs::write(dir.path().join("a.yml"), own("sudo-password")).unwrap();
    std::fs::write(dir.path().join("b.yaml"), own("of-ours")).unwrap();
    std::fs::write(dir.path().join("notes.txt"), "no check").unwrap();
    let (before, all) = (load(None).unwrap(), load(Some(dir.path())).unwrap());
    assert_eq!(all.len(), before.len() + 1);
    let ours: Vec<&str> = all
        .iter()
        .filter(|c| c.title == "Ours")
        .map(|c| &*c.id)
        .collect();
    assert_eq!(ours, ["sudo-password", "of-ours"]);
    assert!(load(Some(&dir.path().join("none"))).is_err());
}

struct Hub {
    dir: Dir,
    inventory: Arc<Inventories>,
    all: Configuration,
}

impl Hub {
    fn new() -> Hub {
        let dir = Dir::new();
        let inventory = Arc::new(Inventories::open(dir.path(), |_| true).unwrap());
        let all = Configuration::open(dir.path(), None, Arc::clone(&inventory)).unwrap();
        Hub {
            dir,
            inventory,
            all,
        }
    }

    /// Has `name` tell `lines`, and gives what is said about that.
    fn tell(&self, name: &str, lines: &str) -> Vec<String> {
        let system = Inventory {
            system: Some(System::default()),
            ..Inventory::default()
        };
        self.take(name, InventoryPart::System, &system);
        self.take(name, InventoryPart::Settings, &host(lines))
    }

    fn take(&self, name: &str, part: InventoryPart, told: &Inventory) -> Vec<String> {
        let taking = self.inventory.begin(name, part).unwrap();
        let (new, batch) = taking
            .compare(&told.encode_to_vec(), &self.all, NOW)
            .unwrap();
        taking.keep(&new).unwrap();
        // Nobody but the hub may say this of a host.
        assert!(batch.is_empty() || batch.sender() == crate::accounts::HUB);
        let mut event = Event::new(0, "", Limits::DEFAULT);
        let say = |raw: std::result::Result<&[u8], _>| {
            assert_eq!(decode_event(raw.unwrap(), &mut event).unwrap(), 0);
            assert_eq!(event.source(), source::CONFIGURATION);
            assert_eq!(event.field("host.name"), Some(name));
            let of = |n: &str| event.field(n).unwrap_or_default();
            format!(
                "{} {} {}: {}",
                of("event.action"),
                of("check.id"),
                of("check.accepted"),
                event.message()
            )
        };
        batch.events().map(say).collect()
    }

    fn accept(&self, check: &str, host: &str) -> std::result::Result<u64, Failed> {
        let risk = AcceptedRisk {
            check_id: check.into(),
            host: host.into(),
            reason: " the gateway\ndoes this ".into(),
            ..AcceptedRisk::default()
        };
        self.all.accept(&risk, "ann", NOW).map(|r| r.id)
    }

    fn list(&self, hosts: &[&str], words: &[&str], state: CheckState) -> Vec<(String, u32)> {
        let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
        let ask = Ask {
            one: hosts.len() == 1,
            hosts: &hosts,
            words,
            state,
            skip: 0,
            most: 500,
            until: Instant::now() + Duration::from_secs(60),
        };
        let page = self.all.list(&ask).unwrap();
        assert!(!page.partial && page.total == page.checks.len());
        let all = page.checks.iter();
        all.map(|(c, n, _)| (c.id.clone(), n.failed)).collect()
    }
}

#[test]
fn a_host_that_gets_worse_or_better_is_told_of() {
    let hub = Hub::new();
    let base = "linux.there = yes\nsudo.there = yes\nsystemd.there = yes\n";
    // The first time nothing is new.
    assert!(hub.tell("web-1", base).is_empty());
    assert!(hub.tell("web-1", base).is_empty());
    let one = format!("{base}sudo.no-password = yes @ /etc/sudoers.d/90 : deploy\n");
    assert_eq!(
        hub.tell("web-1", &one),
        [
            "configuration-weakened sudo-password no: web-1 fails the check \"Nobody becomes \
          root without a password\". sudo.no-password is yes for deploy in /etc/sudoers.d/90"
        ]
    );
    assert!(hub.tell("web-1", &one).is_empty());
    // It failed already, and now there is one more.
    let two = format!("{one}sudo.no-password = yes @ /etc/sudoers : eve\n");
    let told = hub.tell("web-1", &two);
    assert_eq!(told.len(), 1);
    assert!(
        told[0].contains("yes for eve") && !told[0].contains("deploy"),
        "{told:?}"
    );
    // One less is no better yet.
    assert!(hub.tell("web-1", &one).is_empty());
    let told = hub.tell("web-1", base);
    assert!(
        told[0].starts_with("configuration-improved sudo-password no: web-1 passes")
            && told[0].contains("It was: sudo.no-password is yes for deploy"),
        "{told:?}"
    );
    // What could not be read may have been so before.
    let unread = format!("{base}account.no-password = ? @ /etc/shadow\n");
    let wrong = format!("{base}account.no-password = yes : guest\n");
    assert!(hub.tell("web-1", &unread).is_empty());
    assert!(hub.tell("web-1", &wrong).is_empty());
    hub.accept("sudo-password", "web-1").unwrap();
    let told = hub.tell("web-1", &format!("{wrong}{}", one.replace(base, "")));
    assert!(
        told[0].starts_with("configuration-weakened sudo-password yes"),
        "{told:?}"
    );
    // Many at once are not all named.
    let mut many = base.to_owned();
    (0..9).for_each(|i| many.push_str(&format!("account.root-too = yes : r{i}\n")));
    let told = hub.tell("web-1", &many);
    let many = told
        .iter()
        .find(|t| t.contains("account-root-too"))
        .unwrap();
    assert!(
        many.contains("for r4; and 4 more") && !many.contains("for r5"),
        "{many}"
    );
}

#[test]
fn a_risk_somebody_lives_with_is_left_out_of_the_score() {
    let hub = Hub::new();
    hub.tell("web-1", BAD);
    hub.tell("web-2", BAD);
    let before = hub.all.score("web-1").unwrap();
    assert_eq!((before.critical, before.counts.accepted), (3, 0));
    assert_eq!(before.told, NOW);
    let id = hub.accept("account-root-too", "web-1").unwrap();
    let after = hub.all.score("web-1").unwrap();
    assert_eq!((after.critical, after.counts.accepted), (2, 1));
    assert_eq!(after.counts.failed + 1, before.counts.failed);
    assert_eq!(hub.all.score("web-2").unwrap().critical, 3);
    for (check, host, why) in [
        ("account-root-too", "web-1", "already"),
        ("no-such", "web-1", "no such check"),
        ("account-root-too", "web-9", "no inventory"),
    ] {
        let refused = hub.accept(check, host).unwrap_err();
        assert!(format!("{refused:?}").contains(why), "{refused:?}");
    }
    // For every host, but what is said of one alone stands above that.
    let all = hub.accept("account-root-too", "").unwrap();
    assert!(all > id);
    assert_eq!(hub.all.score("web-2").unwrap().critical, 2);
    let c = hub.all.find("account-root-too").unwrap();
    let hosts = ["web-1".to_owned(), "web-2".to_owned()];
    let soon = Instant::now() + Duration::from_secs(60);
    let (results, counts, _) = hub.all.of(c, &hosts, soon).unwrap();
    assert_eq!(counts.accepted, 2);
    let ids: Vec<u64> = results
        .iter()
        .map(|r| r.accepted.as_ref().unwrap().id)
        .collect();
    assert_eq!(ids, [id, all]);
    assert_eq!(results[0].outcome.state, Lived);
    // It outlives a restart, reason and all.
    let data = hub.dir.path();
    let again = Configuration::open(data, None, Arc::clone(&hub.inventory)).unwrap();
    let kept = again.accepted("account-root-too");
    assert_eq!(kept, hub.all.accepted("account-root-too"));
    assert_eq!(
        (kept[1].reason.as_str(), kept[1].by.as_str()),
        ("the gateway\ndoes this", "ann")
    );
    // A host that passes has nothing to live with.
    hub.tell("web-1", GOOD);
    assert_eq!(hub.all.score("web-1").unwrap().counts.accepted, 0);
    // The next host of this name does not begin with it.
    hub.tell("web-1", BAD);
    hub.all.take_back(all).unwrap();
    assert!(hub.all.take_back(all).is_err());
    hub.all.forget("web-1").unwrap();
    assert_eq!(hub.all.score("web-1").unwrap().critical, 3);
}

#[test]
fn what_an_earlier_version_cannot_read_is_kept_for_the_next() {
    let hub = Hub::new();
    hub.tell("web-1", BAD);
    let file = hub.dir.path().join("accepted-risks");
    let strange = "wardeon-accepted-risks 1\nrisk 7\nuntil tomorrow\n";
    std::fs::write(&file, strange).unwrap();
    let again = Configuration::open(hub.dir.path(), None, Arc::clone(&hub.inventory)).unwrap();
    let hub = Hub { all: again, ..hub };
    hub.accept("sudo-password", "").unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("risk 7\nuntil tomorrow\n") && text.contains("check sudo-password"));
    std::fs::write(&file, "wardeon-accepted-risks 2\n").unwrap();
    let inventory = Arc::clone(&hub.inventory);
    assert!(Configuration::open(hub.dir.path(), None, inventory).is_err());
}

#[test]
fn what_fails_comes_first_and_the_worst_of_it() {
    let hub = Hub::new();
    hub.tell("web-1", BAD);
    hub.tell("web-2", GOOD);
    let all = hub.list(&["web-1", "web-2", "web-3"], &[], CheckState::Unspecified);
    assert_eq!(all.len(), hub.all.checks.len());
    assert!(
        all[..3]
            .iter()
            .all(|(id, n)| { *n == 1 && hub.all.find(id).unwrap().severity == Severity::Critical })
    );
    // And last what is about neither.
    let (about, windows) = all.split_at(all.len() - 44);
    assert_eq!(about.last().unwrap(), &("password-length".to_owned(), 0));
    assert!(windows.iter().all(|(id, _)| id.starts_with("windows-")));
    // Of one host they are left out, unless somebody asks for them.
    let of_one = hub.list(&["web-1"], &[], CheckState::Unspecified);
    assert_eq!(of_one.len(), all.len() - 45);
    let found = hub.list(&["web-1", "web-2"], &["ac-6", "ROOT"], Fails);
    let ids: Vec<&str> = found.iter().map(|(id, _)| id.as_str()).collect();
    assert!(
        ids.contains(&"ssh-root-password") && !ids.contains(&"file-cron"),
        "{ids:?}"
    );
    assert!(hub.list(&["web-2"], &[], Fails).is_empty());
    assert_eq!(hub.list(&["web-1"], &[], NotApplicable).len(), 1 + 44);
    // A host that told nothing is in no number.
    assert!(hub.list(&["web-3"], &[], Passes).is_empty());
    assert_eq!(hub.all.score("web-3").unwrap().told, 0);
    let hosts = ["web-1".to_owned()];
    let late = Ask {
        hosts: &hosts,
        one: true,
        words: &[],
        state: CheckState::Unspecified,
        skip: 105,
        most: 500,
        until: Instant::now(),
    };
    let page = hub.all.list(&late).unwrap();
    assert!(page.partial && page.checks.len() == 1 && page.total == 106);
}

#[test]
fn one_that_was_left_out_before_is_not_called_new() {
    let hub = Hub::new();
    let with = |n: std::ops::Range<u32>| {
        let each = n.map(|i| format!("account.root-too = yes : r{i}\n"));
        format!("linux.there = yes\n{}", each.collect::<String>())
    };
    // 50 of them are told and ten are not, of which one takes the place of
    // the first that is fixed.
    assert!(hub.tell("web-1", &with(0..60)).is_empty());
    assert!(hub.tell("web-1", &with(1..60)).is_empty());
}

#[test]
fn a_host_a_check_is_not_about_is_not_listed_for_it() {
    let hub = Hub::new();
    hub.tell("web-1", "linux.there = yes\nsudo.there = yes\n");
    hub.tell("web-2", "linux.there = yes\n");
    let c = hub.all.find("sudo-password").unwrap();
    let hosts = ["web-1".to_owned(), "web-2".to_owned()];
    let soon = Instant::now() + Duration::from_secs(60);
    let (results, counts, _) = hub.all.of(c, &hosts, soon).unwrap();
    let named: Vec<&str> = results.iter().map(|r| r.host.as_str()).collect();
    assert_eq!((named, counts.passed), (vec!["web-1"], 1));
}

#[test]
fn there_are_no_more_checks_and_decisions_than_fit() {
    let dir = Dir::new();
    let own = |n: std::ops::Range<usize>| -> String {
        let one = |i| {
            format!(
                "id: o-{i}\ntitle: T\narea: A\nlevel: low\nwhy: W\nfix: F\napplies: [x]\nexpect: [x]\n"
            )
        };
        n.map(one).collect::<Vec<_>>().join("---\n")
    };
    let room = MAX_CHECKS - load(None).unwrap().len();
    for (n, fits) in [(room, true), (room + 1, false)] {
        // No file holds as many documents as that.
        for (i, from) in (0..n).step_by(100).enumerate() {
            let text = own(from..n.min(from + 100));
            std::fs::write(dir.path().join(format!("{i:02}.yml")), text).unwrap();
        }
        let all = load(Some(dir.path()));
        assert_eq!(all.map(|a| a.len()).ok(), fits.then_some(MAX_CHECKS));
    }

    let mut text = "wardeon-accepted-risks 1\n".to_owned();
    for i in 1..accepted::MAX_ACCEPTED {
        text += &format!("risk {i}\ncheck c\nhost h-{i}\nby ann\nmade 1\nreason x\n");
    }
    std::fs::write(dir.path().join("accepted-risks"), text).unwrap();
    let all = Accepted::open(dir.path()).unwrap();
    let add = |host: &str| {
        let risk = AcceptedRisk {
            check_id: "c".into(),
            host: host.into(),
            reason: "x".into(),
            ..AcceptedRisk::default()
        };
        all.add(&risk, "ann", NOW)
    };
    assert!(add("last").is_ok());
    assert!(matches!(add("more"), Err(Failed::Asked(why)) if why.contains("the most")));
}
