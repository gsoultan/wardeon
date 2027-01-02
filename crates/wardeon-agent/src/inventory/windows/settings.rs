// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How this Windows is set up, as far as that decides who can break into it:
//! each setting by a name of its own, with the value of the registry it is
//! from. As on Linux, the hub knows what is good and what is not (ADR 0023).
//!
//! What a policy of the domain says counts before what somebody set here. What
//! nobody set is not told, except where it depends on which Windows this is:
//! then the agent tells what this one does by itself.
//!
//! Only what is named here is told. A password that Windows keeps in the
//! registry is told as being there, and never read out.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;

use wardeon_windows::account::{self, Account, DISABLED, MAY_HAVE_NO_PASSWORD};
use wardeon_windows::registry::{Key, Room, is_gone};

use super::body::Body;
use super::setting::{self, Setting};

/// Where the registry of this computer begins.
const HOST: &str = "HKLM";

const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const FIREWALL: &str = concat!(
    r"SYSTEM\CurrentControlSet\Services\SharedAccess",
    r"\Parameters\FirewallPolicy"
);
const FIREWALL_POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";

/// A key and a value in it.
type Place<'a> = (&'a str, &'a str);

/// What is a number in the registry, told as it is there. The first place that
/// has one decides.
const NUMBERS: &[(&str, &[Place<'_>])] = &[
    ("lsa.lm-level", &[(LSA, "LmCompatibilityLevel")]),
    ("lsa.no-lm-hash", &[(LSA, "NoLMHash")]),
    ("lsa.restrict-anonymous", &[(LSA, "RestrictAnonymous")]),
    (
        "lsa.restrict-anonymous-accounts",
        &[(LSA, "RestrictAnonymousSAM")],
    ),
    (
        "lsa.everyone-is-anonymous-too",
        &[(LSA, "EveryoneIncludesAnonymous")],
    ),
    (
        "lsa.empty-passwords-here-only",
        &[(LSA, "LimitBlankPasswordUse")],
    ),
    (
        "lsa.wdigest",
        &[(
            r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
            "UseLogonCredential",
        )],
    ),
    ("uac.on", &[(UAC, "EnableLUA")]),
    ("uac.administrators", &[(UAC, "ConsentPromptBehaviorAdmin")]),
    ("uac.own-desktop", &[(UAC, "PromptOnSecureDesktop")]),
    (
        "uac.full-rights-from-afar",
        &[(UAC, "LocalAccountTokenFilterPolicy")],
    ),
    ("screen.locks-after", &[(UAC, "InactivityTimeoutSecs")]),
    (
        "rdp.sign-in-first",
        &[
            (RDP_POLICY, "UserAuthentication"),
            (RDP_LISTENER, "UserAuthentication"),
        ],
    ),
    (
        "rdp.security-layer",
        &[
            (RDP_POLICY, "SecurityLayer"),
            (RDP_LISTENER, "SecurityLayer"),
        ],
    ),
    (
        "autorun.off-for",
        &[(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoDriveTypeAutoRun",
        )],
    ),
    (
        "powershell.scripts-recorded",
        &[(
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging",
        )],
    ),
    (
        "audit.command-lines",
        &[(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
        )],
    ),
    (
        "printers.drivers-by-administrators",
        &[(
            r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
            "RestrictDriverInstallationToAdministrators",
        )],
    ),
    (
        "names.llmnr",
        &[(
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
        )],
    ),
    (
        "winrm.basic",
        &[(WINRM_POLICY, "AllowBasic"), (WINRM, "auth_basic")],
    ),
    (
        "winrm.unencrypted",
        &[
            (WINRM_POLICY, "AllowUnencryptedTraffic"),
            (WINRM, "allow_unencrypted"),
        ],
    ),
    (
        "installer.always-elevated",
        &[(
            r"SOFTWARE\Policies\Microsoft\Windows\Installer",
            "AlwaysInstallElevated",
        )],
    ),
    (
        "updates.turned-off",
        &[(
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate",
        )],
    ),
    (
        "defender.does-not-watch",
        &[
            (
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring",
            ),
            (
                r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring",
            ),
        ],
    ),
];

const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const RDP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const RDP_LISTENER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const RDP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const WINRM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service";
const WINRM_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service";

/// The networks the firewall tells apart, with the keys of each in its policy
/// and in what is set here.
const NETWORKS: &[(&str, &[&str], &str)] = &[
    ("firewall.domain", &["DomainProfile"], "DomainProfile"),
    (
        "firewall.private",
        &["PrivateProfile", "StandardProfile"],
        "StandardProfile",
    ),
    ("firewall.public", &["PublicProfile"], "PublicProfile"),
];

/// A service that Windows starts by itself.
const AUTOMATIC: u64 = 2;
/// One that is started when something needs it.
const ON_DEMAND: u64 = 3;

/// What is told of services that are on, with how late one may start to be
/// that, and the names they begin with.
const ON: &[(&str, u64, &[&str])] = &[
    (
        "service.antivirus",
        AUTOMATIC,
        &[
            "Amsp",
            "avast! Antivirus",
            "AVG Antivirus",
            "AVP",
            "CbDefense",
            "CSFalconService",
            "cyserver",
            "ekrn",
            "EPSecurityService",
            "fshoster",
            "MBAMService",
            "mfemms",
            "ntrtscan",
            "SentinelAgent",
            "SepMasterService",
            "Sophos Endpoint Defense Service",
            "TMBMServer",
            "VSSERV",
            "WinDefend",
            "WRSVC",
        ],
    ),
    ("service.clock", ON_DEMAND, &["W32Time"]),
    ("service.firewall", AUTOMATIC, &["MpsSvc"]),
    ("service.printing", AUTOMATIC, &["Spooler"]),
    ("service.sysmon", AUTOMATIC, &["Sysmon"]),
    ("service.updates", ON_DEMAND, &["wuauserv"]),
    ("server.open", AUTOMATIC, &["TlntSvr"]),
];

/// The server and the client of the first version of SMB, each a driver that
/// is there only where that version is.
const SMB1: [(&str, &str); 2] = [("smb.server.1", "srv"), ("smb.client.1", "mrxsmb10")];

const MAX_SERVICES: usize = 5_000;
/// The most of what Defender leaves out that is told of one kind.
const MAX_LEFT_OUT: usize = 200;
const MAX_ACCOUNTS: usize = 5_000;

/// Which Windows this is, as far as what it does by itself depends on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Kind {
    build: u64,
    server: bool,
    controller: bool,
    /// One for people at home.
    home: bool,
    /// Windows Pro, and none of those for larger firms or for schools.
    pro: bool,
}

/// What a setting is that nobody set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Itself {
    Is(u64),
    /// Nobody can tell from outside.
    Unknown,
}

impl Kind {
    /// Windows 11 24H2 and Windows Server 2025.
    const SIGNS: u64 = 26_100;
    /// The first Windows 10 that did not let guests in everywhere.
    const NO_GUESTS: u64 = 16_299;
    /// Windows 11 22H2.
    const PROTECTS: u64 = 22_621;

    /// Whether the client of SMB talks only to who signs.
    fn client_signs(self) -> Itself {
        Itself::Is(u64::from(self.build >= Kind::SIGNS && !self.home))
    }

    /// Whether the server does.
    fn server_signs(self) -> Itself {
        let signs = self.build >= Kind::SIGNS && !self.home && !self.server;
        Itself::Is(u64::from(signs))
    }

    /// Whether the client takes what a server gives to guests.
    fn takes_guests(self) -> Itself {
        let does = self.build < Kind::NO_GUESTS
            || (!self.server && (self.home || (self.pro && self.build < Kind::SIGNS)));
        Itself::Is(u64::from(does))
    }

    /// Whether other programs are kept out of the one that knows all passwords.
    /// Newer ones do it by themselves in a domain, after a new installation on
    /// the right machine, and leave no trace of that in the registry.
    fn protects_lsa(self) -> Itself {
        if self.build >= Kind::PROTECTS && !self.server {
            Itself::Unknown
        } else {
            Itself::Is(0)
        }
    }

    /// What a domain controller asks of who talks LDAP to it. A new domain is
    /// stricter since Windows Server 2025, and one that was there before is
    /// not.
    fn ldap_signs(self) -> Itself {
        if self.build >= Kind::SIGNS {
            Itself::Unknown
        } else {
            Itself::Is(1)
        }
    }
}

/// What is read over again only when it has changed.
#[derive(Default)]
pub struct Settings {
    /// Stands for all services as they were.
    services: u64,
    /// Those whose program is named without the quotes it needs, and how.
    unquoted: Vec<(String, String)>,
}

/// Where settings are read, and where they are told.
struct At<'a> {
    /// The key that is taken for [`HOST`], which is another one in a test.
    base: &'a str,
    room: &'a mut Room,
    to: &'a mut Body,
}

/// What came of reading a value.
enum Read {
    Number(u64),
    Gone,
    /// It is there, and is nothing that it can be, or may not be read.
    Unread,
}

fn called((key, value): Place<'_>) -> String {
    format!(r"{HOST}\{key}\{value}")
}

impl At<'_> {
    fn open(&mut self, key: &str) -> io::Result<Key> {
        self.room.open(&format!(r"{}\{key}", self.base))
    }

    fn number(&mut self, (key, value): Place<'_>) -> Read {
        let key = match self.open(key) {
            Ok(key) => key,
            Err(e) if is_gone(&e) => return Read::Gone,
            Err(_) => return Read::Unread,
        };
        match key.value(self.room, value) {
            Err(e) if is_gone(&e) => Read::Gone,
            Err(_) => Read::Unread,
            Ok(_) => key
                .number(self.room, value)
                .map_or(Read::Unread, Read::Number),
        }
    }

    fn text(&mut self, (key, value): Place<'_>) -> Option<String> {
        self.open(key).ok()?.text(self.room, value)
    }

    fn tell(&mut self, name: &str, value: &str, file: &str, only: &str) {
        let (value, file, only) = (value.as_bytes(), file.as_bytes(), only.as_bytes());
        let s = Setting {
            name,
            value,
            file,
            only,
        };
        s.tell(self.to);
    }

    /// Tells `name` as the first of `places` has it, or else as it is then.
    fn first(&mut self, name: &str, places: &[Place<'_>], itself: Option<Itself>) {
        for p in places {
            match self.number(*p) {
                Read::Gone => {}
                Read::Unread => return setting::unread(name, called(*p).as_bytes(), self.to),
                Read::Number(n) => return self.tell(name, &n.to_string(), &called(*p), ""),
            }
        }
        match itself {
            None => {}
            Some(Itself::Is(n)) => self.tell(name, &n.to_string(), "", ""),
            Some(Itself::Unknown) => setting::unread(name, b"", self.to),
        }
    }
}

impl Settings {
    /// Writes them all.
    ///
    /// # Errors
    /// If Windows does not say which one it is, without which nobody can say
    /// what the others are.
    pub fn write(&mut self, room: &mut Room, to: &mut Body) -> io::Result<()> {
        let kind = self.registry(&mut At {
            base: HOST,
            room,
            to,
        })?;
        accounts(kind.controller, to);
        Ok(())
    }

    /// Writes what is in the registry.
    fn registry(&mut self, at: &mut At<'_>) -> io::Result<Kind> {
        let kind = windows(at)?;
        for (name, places) in NUMBERS {
            at.first(name, places, None);
        }
        depend(at, kind);
        rdp(at);
        sign_in(at);
        firewall(at);
        defender(at);
        secure_boot(at);
        self.services(at)?;
        Ok(kind)
    }
}

/// Tells which Windows this is. What is not told of this host is then not set,
/// rather than of another system.
fn windows(at: &mut At<'_>) -> io::Result<Kind> {
    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    const ROLE: &str = r"SYSTEM\CurrentControlSet\Control\ProductOptions";
    let none = |what| move || io::Error::other(format!("Windows does not say its {what}"));
    let build = at.text((VERSION, "CurrentBuildNumber"));
    let build = build.and_then(|b| b.parse().ok());
    let build = build.ok_or_else(none("build"))?;
    let role = at.text((ROLE, "ProductType")).ok_or_else(none("role"))?;
    let edition = at.text((VERSION, "EditionID")).unwrap_or_default();
    let controller = role.eq_ignore_ascii_case("LanmanNT");
    let kind = Kind {
        build,
        server: !role.eq_ignore_ascii_case("WinNT"),
        controller,
        home: edition.starts_with("Core"),
        pro: edition.starts_with("Professional") && !edition.starts_with("ProfessionalWork"),
    };
    let role = match kind {
        Kind {
            controller: true, ..
        } => "domain controller",
        Kind { server: true, .. } => "server",
        _ => "workstation",
    };
    at.tell("windows.there", "yes", "", "");
    at.tell("windows.role", role, &called((ROLE, "ProductType")), "");
    let file = called((VERSION, "CurrentBuildNumber"));
    at.tell("windows.build", &build.to_string(), &file, "");
    Ok(kind)
}

/// Tells what is another thing in each Windows as long as nobody sets it.
fn depend(at: &mut At<'_>, kind: Kind) {
    const SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    const CLIENT: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
    const CLIENT_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation";
    const SYSTEM_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\System";
    const NTDS: &str = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters";
    let signs = "RequireSecuritySignature";
    at.first(
        "smb.server.signs",
        &[(SERVER, signs)],
        Some(kind.server_signs()),
    );
    at.first(
        "smb.client.signs",
        &[(CLIENT, signs)],
        Some(kind.client_signs()),
    );
    let guests = "AllowInsecureGuestAuth";
    at.first(
        "smb.client.guests",
        &[(CLIENT_POLICY, guests), (CLIENT, guests)],
        Some(kind.takes_guests()),
    );
    let protected = "RunAsPPL";
    at.first(
        "lsa.protected",
        &[(SYSTEM_POLICY, protected), (LSA, protected)],
        Some(kind.protects_lsa()),
    );
    if kind.controller {
        at.first(
            "ldap.signs",
            &[(NTDS, "LDAPServerIntegrity")],
            Some(kind.ldap_signs()),
        );
    }
    for (name, driver) in SMB1 {
        // Where it is not there nobody can turn it on.
        let driver = format!(r"{SERVICES}\{driver}");
        let Ok(key) = at.open(&driver) else {
            at.tell(name, "0", "", "");
            continue;
        };
        let started = key.number(at.room, "Start").is_some_and(|n| n <= ON_DEMAND);
        let off = name == "smb.server.1" && matches!(at.number((SERVER, "SMB1")), Read::Number(0));
        let on = if started && !off { "1" } else { "0" };
        at.tell(name, on, &format!(r"{HOST}\{driver}"), "");
    }
}

/// Tells whether the screen of this host can be used from others.
fn rdp(at: &mut At<'_>) {
    let denied = "fDenyTSConnections";
    for place in [(RDP_POLICY, denied), (RDP, denied)] {
        match at.number(place) {
            Read::Gone => continue,
            Read::Number(0) => at.tell("rdp.there", "yes", &called(place), ""),
            Read::Number(_) => {}
            Read::Unread => setting::unread("rdp.there", called(place).as_bytes(), at.to),
        }
        return;
    }
}

/// Tells whether somebody is signed in without doing anything.
fn sign_in(at: &mut At<'_>) {
    let auto = (WINLOGON, "AutoAdminLogon");
    if at.text(auto).is_some_and(|t| t.trim() == "1") {
        let who = at.text((WINLOGON, "DefaultUserName")).unwrap_or_default();
        at.tell("sign-in.automatic", "yes", &called(auto), &who);
    }
    let kept = (WINLOGON, "DefaultPassword");
    if at.text(kept).is_some_and(|t| !t.is_empty()) {
        at.tell("sign-in.password-for-all", "yes", &called(kept), "");
    }
}

fn firewall(at: &mut At<'_>) {
    for (name, policies, here) in NETWORKS {
        let of_policy = policies.iter().map(|p| format!(r"{FIREWALL_POLICY}\{p}"));
        let keys: Vec<String> = of_policy.chain([format!(r"{FIREWALL}\{here}")]).collect();
        for (name, value) in [
            ((*name).to_owned(), "EnableFirewall"),
            (format!("{name}.blocks"), "DefaultInboundAction"),
        ] {
            let places: Vec<Place<'_>> = keys.iter().map(|k| (k.as_str(), value)).collect();
            at.first(&name, &places, None);
        }
    }
}

/// Tells what Defender does not look at, and whether others can turn it off.
fn defender(at: &mut At<'_>) {
    let tamper = format!(r"{DEFENDER}\Features");
    if let Ok(key) = at.open(&tamper) {
        let file = format!(r"{HOST}\{tamper}\TamperProtection");
        let name = "defender.guards-itself";
        match key.number(at.room, "TamperProtection") {
            None => {}
            Some(1 | 5) => at.tell(name, "yes", &file, ""),
            Some(4) => at.tell(name, "no", &file, ""),
            // Nobody says what the others mean.
            Some(_) => setting::unread(name, file.as_bytes(), at.to),
        }
    }
    for (name, kind) in [
        ("defender.left-out.path", "Paths"),
        ("defender.left-out.extension", "Extensions"),
        ("defender.left-out.program", "Processes"),
    ] {
        for of in [DEFENDER_POLICY, DEFENDER] {
            let path = format!(r"{of}\Exclusions\{kind}");
            let key = match at.open(&path) {
                Ok(key) => key,
                Err(e) if is_gone(&e) => continue,
                Err(_) => {
                    setting::unread(name, format!(r"{HOST}\{path}").as_bytes(), at.to);
                    continue;
                }
            };
            let mut all = Vec::new();
            let read = key.values(at.room, |n, _| {
                if !n.is_empty() {
                    all.push(n.to_owned());
                }
                all.len() < MAX_LEFT_OUT
            });
            for one in &all {
                at.tell(name, one, &format!(r"{HOST}\{path}"), "");
            }
            if read.is_err() {
                setting::unread(name, format!(r"{HOST}\{path}").as_bytes(), at.to);
            }
        }
    }
}

fn secure_boot(at: &mut At<'_>) {
    let place = (
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    );
    if let Read::Number(n) = at.number(place) {
        let on = if n == 0 { "off" } else { "on" };
        at.tell("kernel.secure-boot", on, &called(place), "");
    }
}

/// The program in `command`, if its path has a space and no quotes around it.
/// Windows then tries each part up to a space as if that were the program.
fn unquoted(command: &str) -> Option<&str> {
    let command = command.trim_start();
    // What is no path to a drive is not looked for like that.
    let is_path = command.get(1..3) == Some(r":\") || command.starts_with('%');
    let end = command.to_ascii_lowercase().find(".exe")?.checked_add(4)?;
    let program = command.get(..end)?;
    (is_path && program.contains(' ')).then_some(program)
}

fn starts_with(name: &str, with: &str) -> bool {
    let start = name.get(..with.len());
    start.is_some_and(|s| s.eq_ignore_ascii_case(with))
}

impl Settings {
    fn services(&mut self, at: &mut At<'_>) -> io::Result<()> {
        let key = at.open(SERVICES)?;
        let (mut all, mut hasher) = (Vec::new(), DefaultHasher::new());
        key.keys_changed(at.room, |name, changed| {
            (name, changed).hash(&mut hasher);
            all.push(name.to_owned());
            all.len() < MAX_SERVICES
        })?;
        let stamp = hasher.finish();
        if self.services != stamp {
            self.unquoted.clear();
            for name in &all {
                let Ok(key) = at.open(&format!(r"{SERVICES}\{name}")) else {
                    continue;
                };
                // And no driver, which is a file of another kind.
                let kind = key.number(at.room, "Type").unwrap_or(0);
                let on = key.number(at.room, "Start").is_some_and(|n| n <= ON_DEMAND);
                let command = key.text(at.room, "ImagePath").unwrap_or_default();
                let program = unquoted(&command).filter(|_| on && kind & 0x30 != 0);
                if let Some(p) = program {
                    self.unquoted.push((name.clone(), p.to_owned()));
                }
            }
            self.services = stamp;
        }
        for (who, program) in &self.unquoted {
            let file = format!(r"{HOST}\{SERVICES}\{who}\ImagePath");
            at.tell("service.without-quotes", program, &file, who);
        }
        for (told, latest, names) in ON {
            for name in &all {
                if !names.iter().any(|n| starts_with(name, n)) {
                    continue;
                }
                let key = format!(r"{SERVICES}\{name}");
                let start = at.open(&key).ok().and_then(|k| k.number(at.room, "Start"));
                if start.is_some_and(|s| s <= *latest) {
                    let value = if name.eq_ignore_ascii_case("TlntSvr") {
                        "telnet"
                    } else {
                        name
                    };
                    at.tell(told, value, &format!(r"{HOST}\{key}"), "");
                }
            }
        }
        Ok(())
    }
}

/// Tells what holds for the accounts of this host and which of them let
/// anybody in. On a domain controller those are all of the domain, and not of
/// the host.
fn accounts(controller: bool, to: &mut Body) {
    let tell = |name: &str, value: &str, only: &str, to: &mut Body| {
        let (value, only) = (value.as_bytes(), only.as_bytes());
        let s = Setting {
            name,
            value,
            only,
            ..Setting::default()
        };
        s.tell(to);
    };
    match account::rules() {
        Ok(rules) => {
            tell("password.length", &rules.length.to_string(), "", to);
            tell("login.lockout.deny", &rules.wrong.to_string(), "", to);
            if let Some(s) = rules.locked.filter(|_| rules.wrong > 0) {
                tell("login.lockout.seconds", &s.to_string(), "", to);
            }
        }
        Err(_) => {
            for name in ["password.length", "login.lockout.deny"] {
                setting::unread(name, b"", to);
            }
        }
    }
    if controller {
        return;
    }
    let mut left = MAX_ACCOUNTS;
    let read = account::accounts(|a| {
        for name in lets_in(&a) {
            tell(name, "yes", &a.name, to);
        }
        left -= 1;
        left > 0
    });
    if read.is_err() {
        for name in [GUEST, NO_PASSWORD] {
            setting::unread(name, b"", to);
        }
    }
}

const GUEST: &str = "account.guest";
const NO_PASSWORD: &str = "account.may-have-no-password";

/// What is wrong with an account that can sign in.
fn lets_in(a: &Account) -> impl Iterator<Item = &'static str> {
    /// The last part of the number of the one for guests, whatever it is
    /// called.
    const GUESTS: u32 = 501;
    let on = a.flags & DISABLED == 0;
    let guest = (on && a.number == GUESTS).then_some(GUEST);
    let open = on && a.number != GUESTS && a.flags & MAY_HAVE_NO_PASSWORD != 0;
    guest.into_iter().chain(open.then_some(NO_PASSWORD))
}

#[cfg(test)]
mod tests;
