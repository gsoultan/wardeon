// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! On Windows: a service, which reads its settings from a file of its own and
//! says what it does in another.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wardeon_agent::{os, say};
use wardeon_core::service::BAD_SETTINGS;
use wardeon_windows::file::{self, Security};
use wardeon_windows::{console, service};

use crate::config::Config;
use crate::state::State;
use crate::{Shared, settings};

#[path = "eventlog.rs"]
mod eventlog;

/// What Windows calls the service.
const SERVICE: &str = "wardeon-agent";

/// What `--help` says of the commands there are only here.
pub const HELP: &str = "\
wardeon-agent service         the same as a service, for Windows to run
wardeon-agent setup [NAME=VALUE ...]
                              as an administrator: makes the folder the agent keeps its
                              settings in, for administrators only, and puts these there
";

/// Who may do what in the agent's folder: the system and administrators all,
/// and nobody else anything, for its key is there.
const RIGHTS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Most bytes in the log. With more it begins again, and the one before is
/// kept beside it.
const MAX_LOG: u64 = 1024 * 1024;

static IS_SERVICE: AtomicBool = AtomicBool::new(false);

/// The folder at the path in the environment variable `name`.
fn folder(name: &str, or: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| or.into(), PathBuf::from)
}

/// Where the agent keeps its settings, its log and what it has seen.
fn home() -> PathBuf {
    folder("ProgramData", r"C:\ProgramData").join("Wardeon")
}

/// Runs a command there is only on this system. `None` if `args` is none.
pub fn command(args: &[&str], agent: fn() -> u8) -> Option<ExitCode> {
    let done = match args {
        ["service"] => {
            RUN.get_or_init(|| agent);
            service::run(SERVICE, as_service)
        }
        ["setup", given @ ..] => setup(&home(), given),
        _ => return None,
    };
    Some(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wardeon-agent: {e}");
            ExitCode::FAILURE
        }
    })
}

static RUN: std::sync::OnceLock<fn() -> u8> = std::sync::OnceLock::new();

fn as_service() -> u8 {
    IS_SERVICE.store(true, Ordering::Release);
    // Without a log it still does its work, and Windows says how it ended.
    let home = home();
    let _ = trust(&home).and_then(|()| tidy_log(&home, true));
    let code = RUN.get().map_or(1, |agent| agent());
    if code != 0 && code != BAD_SETTINGS {
        // Windows starts a service again that ends without saying so. With
        // bad settings nothing would be different.
        std::process::exit(code.into());
    }
    code
}

/// Has the agent say what it says in its log, in another one if that has
/// become long or if it is the `first` time.
fn tidy_log(home: &Path, first: bool) -> io::Result<()> {
    let at = home.join("agent.log");
    let long = std::fs::metadata(&at).is_ok_and(|m| m.len() >= MAX_LOG);
    if long {
        std::fs::rename(&at, home.join("agent.log.1"))?;
    }
    if long || first {
        console::say_in(File::options().create(true).append(true).open(&at)?)?;
    }
    Ok(())
}

/// Does what is to be done now and then: sees to it that the log ends.
pub fn tidy() {
    if IS_SERVICE.load(Ordering::Acquire) {
        let _ = tidy_log(&home(), false);
    }
}

/// Fails if what is at `path` belongs to somebody who has no business there:
/// in a folder that anybody could have made, a file may say anything.
fn trust(path: &Path) -> io::Result<()> {
    let mut rights = Security::default();
    file::facts_at(path, &mut rights)?;
    if rights.is_trusted()? {
        return Ok(());
    }
    let owner = rights.rights().map(|r| r.owner).unwrap_or_default();
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} belongs to {owner:?} and not to the administrators, so what is in it is not to \
             be trusted; look at it, delete it, and run `wardeon-agent setup` as an administrator",
            path.display()
        ),
    ))
}

/// The settings in the agent's file, `agent.env`.
///
/// # Errors
/// If there is one and it cannot be used.
pub fn settings() -> io::Result<Vec<(String, String)>> {
    let home = home();
    let at = home.join("agent.env");
    for path in [&home, &at] {
        match trust(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            trusted => trusted?,
        }
    }
    let text = std::fs::read(&at)?;
    settings::parse(&text).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", at.display())))
}

/// Makes the folder `home` with the settings `given`, each as `NAME=VALUE`.
/// What it has already stays, but for those.
fn setup(home: &Path, given: &[&str]) -> io::Result<()> {
    let given = settings::parse(given.join("\n").as_bytes())?;
    match std::fs::create_dir(home) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => trust(home)?,
        made => made?,
    }
    file::set_rights(home, RIGHTS)?;
    let at = home.join("agent.env");
    let before = match std::fs::read(&at) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => settings::EXAMPLE.into(),
        text => {
            trust(&at)?;
            text?
        }
    };
    let text = settings::with(&before, &given)?;
    let new = home.join("agent.env.new");
    std::fs::write(&new, text)?;
    os::replace(File::options().write(true).open(&new)?, &new, &at)?;
    println!("The agent's settings are in {}", at.display());
    Ok(())
}

/// What this host is called.
pub fn host_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

/// Where the agent says how far it has read.
pub fn positions() -> PathBuf {
    home().join("positions")
}

/// What is checked unless the settings say otherwise: the programs and
/// drivers Windows starts with, the ones attackers put others in place of,
/// what runs when somebody signs in, and who may come in over SSH. A part that
/// is `*` is any one name.
pub fn integrity_paths() -> String {
    const PROGRAMS: [&str; 24] = [
        // Anybody can start these before they sign in.
        "sethc",
        "utilman",
        "osk",
        "narrator",
        "magnify",
        "displayswitch",
        "atbroker",
        // What Windows itself runs.
        "lsass",
        "services",
        "winlogon",
        "userinit",
        "logonui",
        "svchost",
        "taskhostw",
        // What attackers run, or hide from.
        "cmd",
        "reg",
        "net",
        "net1",
        "sc",
        "schtasks",
        "wevtutil",
        "rundll32",
        "regsvr32",
        "mshta",
    ];
    let system = folder("SystemRoot", r"C:\Windows").display().to_string();
    let data = folder("ProgramData", r"C:\ProgramData")
        .display()
        .to_string();
    let programs = folder("ProgramFiles", r"C:\Program Files")
        .display()
        .to_string();
    let disk = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let start = r"Microsoft\Windows\Start Menu\Programs\Startup";
    let mut paths = vec![
        format!(r"{system}\explorer.exe"),
        format!(r"{system}\Tasks"),
        format!(r"{system}\System32\Tasks"),
        format!(r"{system}\System32\drivers"),
        format!(r"{system}\System32\GroupPolicy"),
        format!(r"{system}\System32\inetsrv\config"),
        format!(r"{system}\System32\WindowsPowerShell\v1.0\powershell.exe"),
        format!(r"{system}\System32\WindowsPowerShell\v1.0\profile.ps1"),
        format!(r"{system}\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1"),
        format!(r"{programs}\Wardeon"),
        format!(r"{data}\Wardeon\agent.env"),
        format!(r"{data}\{start}"),
        format!(r"{data}\ssh"),
        format!(r"{disk}\Users\*\AppData\Roaming\{start}"),
        format!(r"{disk}\Users\*\Documents\WindowsPowerShell"),
        format!(r"{disk}\Users\*\Documents\PowerShell"),
        format!(r"{disk}\Users\*\.ssh"),
    ];
    paths.extend(PROGRAMS.map(|p| format!(r"{system}\System32\{p}.exe")));
    paths.join(",")
}

/// What is in those and changes by itself.
pub fn integrity_skip() -> String {
    let system = folder("SystemRoot", r"C:\Windows").display().to_string();
    let tasks = format!(r"{system}\System32\Tasks\Microsoft\Windows");
    [
        format!(r"{tasks}\SoftwareProtectionPlatform\SvcRestartTask"),
        format!(r"{tasks}\UpdateOrchestrator"),
    ]
    .join(",")
}

/// The logs that are read unless the settings say otherwise. Not every host
/// has all of them: Sysmon, PowerShell 7 and the SSH server bring their own.
pub const EVENT_LOGS: &str = "\
Security,System,Application,Windows PowerShell,\
Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,\
Microsoft-Windows-Windows Defender/Operational,\
Microsoft-Windows-Windows Firewall With Advanced Security/Firewall,\
Microsoft-Windows-Sysmon/Operational,\
Microsoft-Windows-TaskScheduler/Operational,\
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational,\
Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational,\
Microsoft-Windows-WMI-Activity/Operational,\
Microsoft-Windows-AppLocker/EXE and DLL,\
OpenSSH/Operational";

/// What is left out of them: what Windows writes again and again and says
/// nothing of an attack that something else does not say better.
pub const EVENT_SKIP: &str = "\
Security:4627,4634,4656,4658,4673,4674,4690,4703,4907,4985,\
5152,5153,5154,5155,5156,5157,5158,5159,5447,\
System:16,7036,10016,\
Windows PowerShell:600,\
Microsoft-Windows-PowerShell/Operational:4105,4106,40961,40962,53504,\
PowerShellCore/Operational:4105,4106,40961,40962,53504,\
Microsoft-Windows-Windows Defender/Operational:1000,1001,1002,1150,1151,2000,2002,2010,\
Microsoft-Windows-TaskScheduler/Operational:\
100,102,107,108,109,110,114,118,119,129,153,200,201,322,325,\
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational:32,34,41,42,\
Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational:261,\
Microsoft-Windows-WMI-Activity/Operational:5857,5858,\
Microsoft-Windows-AppLocker/EXE and DLL:8002";

/// Reads them.
///
/// # Errors
/// If the thread that does cannot be started.
pub fn read_logs(shared: &Arc<Shared>, config: &Config, state: &mut State) -> io::Result<()> {
    eventlog::spawn(Arc::clone(shared), config, state)
}

/// Nothing to do before a thread is started, here.
///
/// # Errors
/// None.
pub fn begin() -> io::Result<()> {
    Ok(())
}

/// Has `stop` called when the agent is to stop.
///
/// # Errors
/// If nobody could say so.
pub fn on_stop(stop: impl Fn() + Send + Sync + 'static) -> io::Result<()> {
    let stop = move || {
        say!("stopping");
        stop();
    };
    if IS_SERVICE.load(Ordering::Acquire) {
        service::on_stop(stop);
        Ok(())
    } else {
        console::on_stop(stop)
    }
}

/// Says that the agent is up.
pub fn ready() {
    service::ready();
}

/// Why nobody can say when a file changes, if that is worth saying. Nobody
/// ever can here, of a file that is written to and stays open.
pub fn blind(_: io::ErrorKind) -> Option<String> {
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn setup_makes_a_folder_of_its_own_and_keeps_what_is_there() {
        let home = std::env::temp_dir().join(format!("wardeon-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let at = home.join("agent.env");
        let has = |line: &str| {
            let text = std::fs::read_to_string(&at).unwrap();
            text.lines().any(|l| l == line)
        };
        setup(
            &home,
            &["WARDEON_AGENT_KEY=one", "WARDEON_AGENT_NAME=win 01"],
        )
        .unwrap();
        assert!(has("WARDEON_AGENT_KEY=one") && has("WARDEON_AGENT_NAME=win 01"));
        let mut rights = Security::default();
        file::facts_at(&home, &mut rights).unwrap();
        let text = rights.rights().unwrap().text;
        assert!(
            !text.contains(";;;WD)") && !text.contains(";;;BU)"),
            "{text}"
        );
        setup(&home, &["WARDEON_AGENT_KEY=two"]).unwrap();
        assert!(has("WARDEON_AGENT_KEY=two") && has("WARDEON_AGENT_NAME=win 01"));
        assert!(!has("WARDEON_AGENT_KEY=one"));
        setup(&home, &[]).unwrap();
        assert!(has("WARDEON_AGENT_KEY=two"));
        assert!(setup(&home, &["--help"]).is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_log_ends_and_the_one_before_is_kept() {
        let home = std::env::temp_dir().join(format!("wardeon-log-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let at = home.join("agent.log");
        let long = vec![b'x'; usize::try_from(MAX_LOG).unwrap()];
        std::fs::write(&at, &long).unwrap();
        tidy_log(&home, false).unwrap();
        assert_eq!(std::fs::metadata(&at).unwrap().len(), 0);
        let before = std::fs::read(home.join("agent.log.1")).unwrap();
        assert!(before == long);
        tidy_log(&home, false).unwrap();
        std::fs::write(&at, &long).unwrap();
        tidy_log(&home, false).unwrap();
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 2);
    }
}
