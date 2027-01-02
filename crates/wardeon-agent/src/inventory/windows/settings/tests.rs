// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is told of a registry, and of the Windows the tests run on.

#![allow(clippy::unwrap_used)]

use kinetio_http::protobuf::Message;
use wardeon_windows::eventlog::is_wine;
use wardeon_windows::process::Process;

use super::super::tests::run;
use super::*;

#[derive(Message, Default)]
struct Told {
    #[proto(9)]
    settings: Vec<One>,
}

#[derive(Message, Clone, Default)]
struct One {
    #[proto(1)]
    name: String,
    #[proto(2)]
    value: String,
    #[proto(3)]
    file: String,
    #[proto(4)]
    only: String,
    #[proto(5)]
    unread: bool,
}

fn lines(body: &mut Body) -> Vec<String> {
    let all = Told::decode(body.done()).unwrap().settings;
    all.iter()
        .map(|s| {
            let value = if s.unread { "?" } else { &s.value };
            let mut line = format!("{}={value}", s.name);
            if !s.file.is_empty() {
                line += &format!(" {}", s.file);
            }
            if !s.only.is_empty() {
                line += &format!(" for {}", s.only);
            }
            line
        })
        .collect()
}

/// A registry of this test's own, below the keys of whoever runs it.
struct Registry {
    base: String,
    room: Room,
    settings: Settings,
}

const TEN: &str = r#"
[SOFTWARE\Microsoft\Windows NT\CurrentVersion]
"CurrentBuildNumber"="19045"
"EditionID"="Enterprise"
[SYSTEM\CurrentControlSet\Control\ProductOptions]
"ProductType"="WinNT"
[SYSTEM\CurrentControlSet\Services]
"#;

impl Registry {
    fn new(name: &str) -> Registry {
        let me = Process::open(std::process::id()).unwrap().owner().unwrap();
        let of = format!("wardeon-settings-{name}-{}", std::process::id());
        let mut it = Registry {
            base: format!(r"HKU\{me}\Software\{of}"),
            room: Room::default(),
            settings: Settings::default(),
        };
        it.set(TEN);
        it
    }

    /// Puts there what is in `text`, in the way `reg.exe` has it in files, with
    /// keys below this one.
    fn set(&mut self, text: &str) {
        let base = self.base.replacen("HKU", "HKEY_USERS", 1);
        let mut file = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
        for line in text.lines().filter(|l| !l.is_empty()) {
            let line = match line.strip_prefix("[-") {
                Some(key) => format!(r"[-{base}\{key}"),
                None => line.replacen('[', &format!(r"[{base}\"), line.starts_with('[').into()),
            };
            file += &line;
            file += "\r\n";
        }
        let path = self.base.rsplit('\\').next().unwrap();
        let path = std::env::temp_dir().join(format!("{path}.reg"));
        std::fs::write(&path, file).unwrap();
        run("reg", &["import", path.to_str().unwrap()]);
        std::fs::remove_file(path).unwrap();
    }

    /// What is told whose names begin with one of `of`.
    fn told(&mut self, of: &[&str]) -> Vec<String> {
        let mut to = Body::default();
        let mut at = At {
            base: &self.base,
            room: &mut self.room,
            to: &mut to,
        };
        self.settings.registry(&mut at).unwrap();
        let all = lines(&mut to).into_iter();
        all.filter(|l| of.iter().any(|o| l.starts_with(o)))
            .collect()
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let delete = ["delete", &self.base, "/f"];
        let _ = std::process::Command::new("reg").args(delete).output();
    }
}

#[test]
fn a_setting_is_told_with_where_it_is_and_one_that_is_not_there_is_not() {
    let mut it = Registry::new("numbers");
    let bare = it.told(&[""]);
    assert_eq!(
        bare,
        [
            "windows.there=yes",
            r"windows.role=workstation HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions\ProductType",
            r"windows.build=19045 HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber",
            "smb.server.signs=0",
            "smb.client.signs=0",
            "smb.client.guests=0",
            "lsa.protected=0",
            "smb.server.1=0",
            "smb.client.1=0",
        ]
    );
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Control\Lsa]
"LmCompatibilityLevel"=dword:00000005
"NoLMHash"="1"
"RunAsPPL"=dword:00000001
[SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service]
"auth_basic"=dword:00000001
"allow_unencrypted"=dword:00000001
[SOFTWARE\Policies\Microsoft\Windows\WinRM\Service]
"AllowBasic"=dword:00000000
"#,
    );
    // What a policy says counts, and text is no number.
    assert_eq!(
        it.told(&["lsa", "winrm"]),
        [
            r"lsa.lm-level=5 HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel",
            r"lsa.no-lm-hash=? HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash",
            r"winrm.basic=0 HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\AllowBasic",
            r"winrm.unencrypted=1 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service\allow_unencrypted",
            r"lsa.protected=1 HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL",
        ]
    );
}

#[test]
fn what_each_windows_does_by_itself_is_told() {
    use Itself::{Is, Unknown};
    let pc = |build| Kind {
        build,
        ..Kind::default()
    };
    let pro = |build| Kind {
        pro: true,
        ..pc(build)
    };
    let home = |build| Kind {
        home: true,
        ..pc(build)
    };
    let server = |build| Kind {
        server: true,
        ..pc(build)
    };
    for (kind, client, own, guests) in [
        (pc(15_063), 0, 0, 1),
        (pc(19_045), 0, 0, 0),
        (pc(26_100), 1, 1, 0),
        (pro(19_045), 0, 0, 1),
        (pro(22_631), 0, 0, 1),
        (pro(26_100), 1, 1, 0),
        (home(19_045), 0, 0, 1),
        (home(26_100), 0, 0, 1),
        (server(14_393), 0, 0, 1),
        (server(20_348), 0, 0, 0),
        (server(26_100), 1, 0, 0),
    ] {
        assert_eq!(kind.client_signs(), Is(client), "{kind:?}");
        assert_eq!(kind.server_signs(), Is(own), "{kind:?}");
        assert_eq!(kind.takes_guests(), Is(guests), "{kind:?}");
    }
    for (kind, protects) in [
        (pc(22_000), Is(0)),
        (pc(22_621), Unknown),
        (server(26_100), Is(0)),
    ] {
        assert_eq!(kind.protects_lsa(), protects, "{kind:?}");
    }
    assert_eq!(server(20_348).ldap_signs(), Is(1));
    assert_eq!(server(26_100).ldap_signs(), Unknown);

    let mut it = Registry::new("kinds");
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Control\ProductOptions]
"ProductType"="LanmanNT"
[SOFTWARE\Microsoft\Windows NT\CurrentVersion]
"CurrentBuildNumber"="26100"
"EditionID"="ServerStandard"
"#,
    );
    assert_eq!(
        it.told(&["ldap", "smb.server.s", "smb.client.s"]),
        ["smb.server.signs=0", "smb.client.signs=1", "ldap.signs=?"]
    );
    let role = it.told(&["windows.role"]);
    assert!(role.iter().all(|r| r.contains("=domain controller ")));
    assert_eq!(role.len(), 1);
    let edition = |it: &mut Registry, name: &str| {
        it.set(&format!(
            "[SYSTEM\\CurrentControlSet\\Control\\ProductOptions]\n\"ProductType\"=\"WinNT\"\n\
             [SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion]\n\
             \"CurrentBuildNumber\"=\"22631\"\n\"EditionID\"=\"{name}\"\n"
        ));
        it.told(&["smb.client.guests", "lsa.protected"])
    };
    let unsure = "lsa.protected=?";
    for (name, guests) in [
        ("Professional", "smb.client.guests=1"),
        ("ProfessionalWorkstation", "smb.client.guests=0"),
        ("CoreSingleLanguage", "smb.client.guests=1"),
        ("Education", "smb.client.guests=0"),
    ] {
        assert_eq!(edition(&mut it, name), [guests, unsure], "{name}");
    }
}

#[test]
fn the_first_version_of_smb_is_on_where_its_driver_is() {
    let mut it = Registry::new("smb");
    let on = |it: &mut Registry| {
        let all = it.told(&["smb.server.1", "smb.client.1"]);
        let values = all.iter().map(|l| l.split(['=', ' ']).nth(1).unwrap());
        values.collect::<String>()
    };
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Services\srv]
"Start"=dword:00000003
[SYSTEM\CurrentControlSet\Services\mrxsmb10]
"Start"=dword:00000002
"#,
    );
    assert_eq!(on(&mut it), "11");
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters]
"SMB1"=dword:00000000
[SYSTEM\CurrentControlSet\Services\mrxsmb10]
"Start"=dword:00000004
"#,
    );
    assert_eq!(on(&mut it), "00");
    it.set("[-SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters]\n[SYSTEM\\CurrentControlSet\\Services\\srv]\n\"Start\"=dword:00000004\n");
    assert_eq!(on(&mut it), "00");
}

#[test]
fn who_is_let_in_is_told_and_no_password_is() {
    let mut it = Registry::new("sign-in");
    let of = ["rdp.there", "sign-in"];
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Control\Terminal Server]
"fDenyTSConnections"=dword:00000001
[SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="0"
"DefaultUserName"="kiosk"
"DefaultPassword"=""
"#,
    );
    assert!(it.told(&of).is_empty());
    it.set(
        r#"
[SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services]
"fDenyTSConnections"=dword:00000000
[SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"AutoAdminLogon"="1"
"DefaultPassword"="hunter2"
"#,
    );
    let told = it.told(&of);
    assert_eq!(
        told,
        [
            r"rdp.there=yes HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDenyTSConnections",
            r"sign-in.automatic=yes HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon for kiosk",
            r"sign-in.password-for-all=yes HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword",
        ]
    );
    assert!(!it.told(&[""]).concat().contains("hunter2"));
    // The policy is what counts.
    it.set(
        "[SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services]\n\"fDenyTSConnections\"=dword:00000001\n[SYSTEM\\CurrentControlSet\\Control\\Terminal Server]\n\"fDenyTSConnections\"=dword:00000000\n",
    );
    assert!(it.told(&["rdp.there"]).is_empty());
}

#[test]
fn what_protects_a_host_and_what_that_leaves_out_is_told() {
    let mut it = Registry::new("protection");
    it.set(
        r#"
[SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile]
"EnableFirewall"=dword:00000001
[SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile]
"EnableFirewall"=dword:00000001
"DefaultInboundAction"=dword:00000001
[SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile]
"EnableFirewall"=dword:00000000
[SYSTEM\CurrentControlSet\Services\WinDefend]
"Start"=dword:00000003
[SYSTEM\CurrentControlSet\Services\AVP21.3]
"Start"=dword:00000002
[SYSTEM\CurrentControlSet\Services\TlntSvr]
"Start"=dword:00000002
[SYSTEM\CurrentControlSet\Services\wuauserv]
"Start"=dword:00000004
[SYSTEM\CurrentControlSet\Services\W32Time]
"Start"=dword:00000003
[SYSTEM\CurrentControlSet\Control\SecureBoot\State]
"UEFISecureBootEnabled"=dword:00000000
[SOFTWARE\Microsoft\Windows Defender\Features]
"TamperProtection"=dword:00000004
[SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths]
"C:\\"=dword:00000000
[SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions]
"ps1"="0"
"#,
    );
    let short = |it: &mut Registry| {
        let of = ["firewall", "service", "server", "kernel", "defender"];
        let all = it.told(&of).into_iter();
        // Where each is, in short.
        all.map(|l| {
            let (l, file) = l.split_once(' ').unwrap();
            let policy = if file.contains("Policies") {
                " by policy"
            } else {
                ""
            };
            format!("{l}{policy}")
        })
        .collect::<Vec<_>>()
    };
    assert_eq!(
        short(&mut it),
        [
            "firewall.domain=1",
            "firewall.private=0 by policy",
            "firewall.private.blocks=1",
            "defender.guards-itself=no",
            "defender.left-out.path=C:\\",
            "defender.left-out.extension=ps1 by policy",
            "kernel.secure-boot=off",
            "service.antivirus=AVP21.3",
            "service.clock=W32Time",
            "server.open=telnet",
        ]
    );
    for (value, is) in [(5, "yes"), (1, "yes"), (0, "?")] {
        it.set(&format!(
            "[SOFTWARE\\Microsoft\\Windows Defender\\Features]\n\"TamperProtection\"=dword:{value}\n"
        ));
        let told = short(&mut it);
        assert!(told.contains(&format!("defender.guards-itself={is}")));
    }
}

#[test]
fn a_program_whose_path_needs_quotes_and_has_none_is_told() {
    for (command, program) in [
        (
            r"C:\Program Files\A B\x.exe -k",
            Some(r"C:\Program Files\A B\x.exe"),
        ),
        (r#""C:\Program Files\x.exe" -k"#, None),
        (r"C:\Windows\x.exe -a b", None),
        (
            r"%ProgramFiles%\A B\X.EXE",
            Some(r"%ProgramFiles%\A B\X.EXE"),
        ),
        (r"\SystemRoot\System 32\x.exe", None),
        (r"C:\Program Files\driver.sys", None),
        ("", None),
        ("é", None),
    ] {
        assert_eq!(unquoted(command), program, "{command}");
    }
    let mut it = Registry::new("quotes");
    let service = |name: &str, kind: u32, start: u32| {
        format!(
            "[SYSTEM\\CurrentControlSet\\Services\\{name}]\n\"Type\"=dword:{kind:x}\n\
             \"Start\"=dword:{start}\n\"ImagePath\"=\"C:\\\\Some Folder\\\\{name}.exe\"\n"
        )
    };
    it.set(&(service("one", 0x10, 2) + &service("driver", 1, 2) + &service("off", 0x10, 4)));
    let is = |names: &[&str]| -> Vec<String> {
        let line = |n: &&str| {
            format!(
                r"service.without-quotes=C:\Some Folder\{n}.exe HKLM\SYSTEM\CurrentControlSet\Services\{n}\ImagePath for {n}"
            )
        };
        names.iter().map(line).collect()
    };
    assert_eq!(it.told(&["service"]), is(&["one"]));
    // Read over again, for it changed, and told again when it did not.
    it.set(&service("two", 0x20, 3));
    assert_eq!(it.told(&["service"]), is(&["one", "two"]));
    assert_eq!(it.told(&["service"]), is(&["one", "two"]));
    it.set("[-SYSTEM\\CurrentControlSet\\Services\\one]\n");
    assert_eq!(it.told(&["service"]), is(&["two"]));
}

#[test]
fn an_account_that_lets_anybody_in_is_told() {
    let lets = |number, flags| {
        let a = Account {
            number,
            flags,
            ..Account::default()
        };
        lets_in(&a).collect::<Vec<_>>()
    };
    assert_eq!(lets(501, MAY_HAVE_NO_PASSWORD), [GUEST]);
    assert_eq!(lets(1001, MAY_HAVE_NO_PASSWORD), [NO_PASSWORD]);
    assert!(lets(1001, 0).is_empty());
    assert!(lets(501, DISABLED).is_empty());
    assert!(lets(1001, MAY_HAVE_NO_PASSWORD | DISABLED).is_empty());
}

/// Prints what there is, for who wants to see it.
#[test]
fn this_host_is_told_as_it_is_set_up() {
    let (mut settings, mut room, mut to) = (Settings::default(), Room::default(), Body::default());
    settings.write(&mut room, &mut to).unwrap();
    let all = lines(&mut to);
    all.iter().for_each(|l| println!("{l}"));
    assert!(all.contains(&"windows.there=yes".to_owned()));
    let begun = std::time::Instant::now();
    let mut to = Body::default();
    settings.write(&mut room, &mut to).unwrap();
    println!("again: {:?}, {} bytes", begun.elapsed(), to.done().len());
    if is_wine() {
        return;
    }
    for name in [
        "uac.on=1 ",
        "firewall.public=",
        "service.firewall=",
        "password.length=",
    ] {
        assert!(all.iter().any(|l| l.starts_with(name)), "{name}");
    }
}

/// Every name that is told of Windows stands in the documentation, and nothing
/// does that is not.
#[test]
fn every_setting_that_is_told_is_written_down() {
    let doc = include_str!("../../../../../../doc/checks.md");
    let (_, doc) = doc
        .split_once("## What the agent tells of Windows")
        .unwrap();
    let known = doc.lines().filter_map(|l| l.strip_prefix("| `"));
    let mut known: Vec<&str> = known.map(|l| l.split('`').next().unwrap()).collect();
    let code = include_str!("../settings.rs");
    let prefixes = [
        "account.",
        "audit.",
        "autorun.",
        "defender.",
        "firewall.",
        "installer.",
        "kernel.",
        "ldap.",
        "login.",
        "lsa.",
        "names.",
        "password.",
        "powershell.",
        "printers.",
        "rdp.",
        "screen.",
        "server.",
        "service.",
        "sign-in.",
        "smb.",
        "uac.",
        "updates.",
        "windows.",
        "winrm.",
    ];
    let is_name = |s: &str| {
        prefixes
            .iter()
            .any(|p| s.starts_with(p) && s.len() > p.len())
    };
    let mut told: Vec<&str> = code.split(['"', '\n']).filter(|s| is_name(s)).collect();
    let blocks: Vec<String> = NETWORKS.iter().map(|n| format!("{}.blocks", n.0)).collect();
    told.extend(blocks.iter().map(String::as_str));
    for all in [&mut known, &mut told] {
        all.sort_unstable();
        all.dedup();
    }
    assert_eq!(told, known);
}
