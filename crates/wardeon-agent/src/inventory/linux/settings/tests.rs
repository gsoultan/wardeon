// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{PermissionsExt as _, symlink};

use kinetio_http::protobuf::Message;

use super::super::tests::Host;
use super::*;

#[derive(Message, Default, Debug)]
struct Told {
    #[proto(9)]
    settings: Vec<One>,
}

#[derive(Message, Default, Debug)]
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

/// The settings of `host` whose names begin with `of`, each as a line.
fn told(host: &Host, of: &str) -> Vec<String> {
    let (mut names, mut reader, mut to) = (Names::default(), Reader::default(), Body::default());
    names.read(&host.0, &mut reader);
    write(&host.0, &names, &mut reader, &mut to).unwrap();
    let all = Told::decode(to.done()).unwrap().settings;
    let all = all.into_iter().filter(|s| s.name.starts_with(of));
    all.map(|s| {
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

/// One with the accounts that every host has.
fn host(name: &str) -> Host {
    let host = Host::new(&format!("settings-{name}"));
    host.with("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    host.with("etc/shadow", "root:*:19000:0:99999:7:::\n");
    host.with("etc/group", "root:x:0:\n");
    host
}

fn mode(host: &Host, path: &str, mode: u32) {
    let how = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(host.0.join(path), how).unwrap();
}

#[test]
fn of_the_ssh_server_the_first_line_holds_and_match_is_for_some() {
    let host = host("sshd");
    let config = "\
# PermitRootLogin yes
Include /etc/ssh/sshd_config.d/*.conf
Port 22
Port 2222
PermitRootLogin yes
passwordauthentication=no # as agreed
Ciphers -3des-cbc
MACs \"hmac-sha1,hmac-md5\"
AllowUsers ann
AllowUsers bob  carl
Banner /etc/issue
Match User backup,ann Address 10.0.0.0/8
    PasswordAuthentication yes
    PasswordAuthentication no
Match all
    X11Forwarding yes
";
    host.with("etc/ssh/sshd_config", config);
    // Without a server its files say nothing.
    assert!(told(&host, "sshd").is_empty());
    host.with("usr/sbin/sshd", "");
    host.with("etc/ssh/sshd_config.d/20-b.conf", "PermitRootLogin no\n");
    host.with(
        "etc/ssh/sshd_config.d/10-a.conf",
        "ChallengeResponseAuthentication no\n\
         PermitRootLogin prohibit-password\nMatch Group sftp\nAllowTcpForwarding no\n",
    );
    host.with("etc/ssh/sshd_config.d/old.conf.bak", "PermitRootLogin 1\n");
    let a = "/etc/ssh/sshd_config.d/10-a.conf";
    let main = "/etc/ssh/sshd_config";
    assert_eq!(
        told(&host, "sshd"),
        [
            format!("sshd.there=yes {main}"),
            format!("sshd.kbdinteractiveauthentication=no {a}"),
            format!("sshd.permitrootlogin=prohibit-password {a}"),
            // What begins in a file ends with it.
            format!("sshd.allowtcpforwarding=no {a} for Group sftp"),
            format!("sshd.port=22 {main}"),
            format!("sshd.port=2222 {main}"),
            format!("sshd.passwordauthentication=no {main}"),
            format!("sshd.macs=hmac-sha1,hmac-md5 {main}"),
            format!("sshd.allowusers=ann {main}"),
            format!("sshd.allowusers=bob carl {main}"),
            format!(
                "sshd.passwordauthentication=yes {main} for User backup,ann Address 10.0.0.0/8"
            ),
            format!("sshd.x11forwarding=yes {main}"),
        ]
    );
    std::fs::remove_dir_all(host.0.join("etc/ssh")).unwrap();
    assert_eq!(told(&host, "sshd"), [format!("sshd.there=yes {main}")]);
}

#[test]
fn files_that_name_themselves_are_read_to_an_end() {
    let host = host("loop");
    host.with("usr/sbin/sshd", "");
    host.with(
        "etc/ssh/sshd_config",
        "Include sshd_config\nInclude sshd_config\nPort 7\n",
    );
    host.with("etc/sudoers", "@include /etc/sudoers\n@include sudoers\n");
    assert!(told(&host, "sshd.port").len() <= 100);
    assert_eq!(told(&host, "sudo").len(), 1);
}

#[test]
fn what_cannot_be_read_is_not_told_as_if_it_were_not_there() {
    let host = host("unread");
    host.with("usr/sbin/sshd", "");
    // A folder cannot be read as a file, whoever tries.
    for file in ["etc/ssh/sshd_config", "etc/sudoers.d/a"] {
        std::fs::create_dir_all(host.0.join(file)).unwrap();
    }
    host.with(
        "etc/sudoers",
        "%a ALL = NOPASSWD: ALL\n@includedir /etc/sudoers.d\n",
    );
    let ssh = told(&host, "sshd");
    assert!(ssh.contains(&"sshd.there=yes /etc/ssh/sshd_config".to_owned()));
    assert_eq!(ssh.len(), 1 + sshd::TOLD.len());
    assert!(ssh.contains(&"sshd.permitrootlogin=? /etc/ssh/sshd_config".to_owned()));
    assert_eq!(
        told(&host, "sudo"),
        [
            "sudo.no-password=yes /etc/sudoers for %a",
            "sudo.there=yes /etc/sudoers",
            "sudo.no-password=? /etc/sudoers",
            "sudo.logfile=? /etc/sudoers",
            "sudo.pty=? /etc/sudoers",
        ]
    );
    std::fs::remove_file(host.0.join("etc/shadow")).unwrap();
    assert_eq!(
        told(&host, "account"),
        [
            "account.no-password=? /etc/shadow",
            "account.password-kept=? /etc/shadow"
        ]
    );
    // Without that one nobody knows whose the others are.
    std::fs::remove_file(host.0.join("etc/passwd")).unwrap();
    let (names, mut reader, mut to) = (Names::default(), Reader::default(), Body::default());
    assert!(write(&host.0, &names, &mut reader, &mut to).is_err());
}

#[test]
fn who_becomes_root_without_a_password_is_told() {
    let host = host("sudo");
    assert!(told(&host, "sudo").is_empty());
    host.with(
        "etc/sudoers",
        "Defaults env_reset, use_pty\n\
         Defaults:ann !authenticate\n\
         Defaults logfile=\"/var/log/sudo.log\"\n\
         # %old ALL=(ALL) NOPASSWD: ALL\n\
         root ALL=(ALL:ALL) ALL\n\
         %wheel ALL=(ALL) \\\n  NOPASSWD : ALL\n\
         Cmnd_Alias NOPASSWD_ONES = /bin/ls\n\
         User_Alias X = NOPASSWD\n\
         #includedir /etc/sudoers.d\n",
    );
    host.with("etc/sudoers.d/deploy", "deploy ALL=NOPASSWD: /bin/true\n");
    host.with("etc/sudoers.d/off.disabled", "eve ALL=NOPASSWD: ALL\n");
    host.with("etc/sudoers.d/copy~", "eve ALL=NOPASSWD: ALL\n");
    assert_eq!(
        told(&host, "sudo"),
        [
            "sudo.pty=yes /etc/sudoers",
            "sudo.no-password=yes /etc/sudoers for Defaults:ann",
            "sudo.logfile=yes /etc/sudoers",
            "sudo.no-password=yes /etc/sudoers for %wheel",
            "sudo.no-password=yes /etc/sudoers.d/deploy for deploy",
            "sudo.there=yes /etc/sudoers",
        ]
    );
    host.with("etc/sudoers", "Defaults !use_pty\n");
    assert_eq!(told(&host, "sudo.pty"), ["sudo.pty=no /etc/sudoers"]);
}

#[test]
fn what_is_wrong_with_an_account_is_told_and_no_hash() {
    let host = host("accounts");
    host.with(
        "etc/passwd",
        "root:x:0:0::/root:/bin/bash\n\
         toor:x:0:0::/root:/bin/sh\n\
         ann:x:1000:1000::/home/ann:/bin/bash\n\
         bob::1001:1001::/home/bob:/bin/bash\n\
         carl:$6$salt$hash:1002:1002::/home/carl:/bin/bash\n\
         dora:x:1000:1000::/home/ann:/bin/bash\n",
    );
    host.with(
        "etc/shadow",
        "root:!$6$salt$hash:1::::::\nann:$y$j9T$salt$hash:1::::::\n\
         toor:$1$salt$hash:1::::::\ndora::1::::::\nold:abJnggxhB/yWI:1::::::\n",
    );
    host.with(
        "etc/login.defs",
        "#UMASK 000\nUMASK\t\t022\nUMASK 027\nENCRYPT_METHOD YESCRYPT\nPASS_MAX_DAYS 99999\n",
    );
    let (passwd, shadow) = ("/etc/passwd", "/etc/shadow");
    assert_eq!(
        told(&host, "account"),
        [
            format!("account.root-too=yes {passwd} for toor"),
            format!("account.no-password=yes {passwd} for bob"),
            format!("account.password-for-all=yes {passwd} for carl"),
            format!("account.same-id=yes {passwd} for dora"),
            format!("account.password-kept=yescrypt {shadow} for ann"),
            format!("account.password-kept=md5 {shadow} for toor"),
            format!("account.no-password=yes {shadow} for dora"),
            format!("account.password-kept=des {shadow} for old"),
        ]
    );
    assert_eq!(
        told(&host, "login."),
        [
            "login.ENCRYPT_METHOD=YESCRYPT /etc/login.defs",
            "login.UMASK=027 /etc/login.defs"
        ]
    );
}

#[test]
fn what_is_asked_of_a_password_is_told_from_where_it_holds() {
    let host = host("pam");
    assert!(told(&host, "pam").is_empty());
    host.with("etc/security/pwquality.conf", "# minlen = 8\nminlen = 10\n");
    host.with(
        "etc/security/pwquality.conf.d/a.conf",
        "minlen=14\nminclass = 3 # of four\n",
    );
    host.with("etc/security/faillock.conf", "deny = 5\nsilent\n");
    host.with(
        "etc/pam.d/common-password",
        "#password requisite pam_pwhistory.so\n\
         password requisite /lib/security/pam_pwquality.so retry=3 minclass=4\n",
    );
    host.with(
        "etc/pam.d/su",
        "#auth required pam_wheel.so\nauth sufficient pam_wheel.so\n",
    );
    let of_passwords = |host: &Host| {
        let mut all = told(host, "");
        all.retain(|s| {
            ["login.", "pam.", "password.", "su."]
                .iter()
                .any(|o| s.starts_with(o))
        });
        all
    };
    assert_eq!(
        of_passwords(&host),
        [
            "login.lockout.deny=5 /etc/security/faillock.conf",
            "pam.there=yes /etc/pam.d",
            "password.quality=pam_pwquality /etc/pam.d/common-password",
            "password.quality.minclass=4 /etc/pam.d/common-password",
            "password.quality.minlen=10 /etc/security/pwquality.conf",
        ]
    );
    host.with("etc/pam.d/su", "auth  required  pam_wheel.so use_uid\n");
    host.with(
        "etc/pam.d/system-auth",
        "auth required pam_faillock.so preauth deny=3\n\
         password required pam_pwhistory.so\n",
    );
    for s in [
        "login.lockout=pam_faillock /etc/pam.d/system-auth",
        "login.lockout.deny=3 /etc/pam.d/system-auth",
        "password.history=pam_pwhistory /etc/pam.d/system-auth",
        "su.limited=pam_wheel /etc/pam.d/su",
    ] {
        assert!(told(&host, "").contains(&s.to_owned()), "{s}");
    }
}

#[test]
fn files_are_told_with_who_may_do_what_and_none_far_away() {
    let host = host("files");
    let me = std::fs::metadata(&host.0).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let (uid, gid) = (me.uid(), me.gid());
    host.with(
        "etc/passwd",
        format!(
            "me:x:{uid}:{gid}::/home/me:/bin/bash\nfar:x:5:5::/far/home:/bin/bash\n\
             farm:x:6:6::/farm:/bin/bash\nsvc:x:7:7::/svc:/usr/sbin/nologin\n"
        ),
    );
    host.with("etc/group", format!("us:x:{gid}:\n"));
    host.with("home/me/.ssh/authorized_keys", "ssh-ed25519 AAAA me\n");
    host.with("home/me/.rhosts", "+ +\n");
    for d in ["far/home", "farm", "svc"] {
        std::fs::create_dir_all(host.0.join(d)).unwrap();
    }
    host.with(
        "proc/1/mounts",
        "/dev/sda1 / ext4 rw 0 0\nsrv:/x /far nfs4 rw 0 0\n\
         tmpfs /tmp tmpfs rw 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n",
    );
    host.with("etc/ssh/ssh_host_rsa_key", "")
        .with("etc/ssh/ssh_host_rsa_key.pub", "");
    for (path, how) in [
        ("etc/passwd", 0o666),
        ("etc/shadow", 0o640),
        ("etc/ssh/ssh_host_rsa_key", 0o600),
        ("home/me", 0o755),
        ("home/me/.ssh", 0o700),
        ("home/me/.ssh/authorized_keys", 0o622),
        ("home/me/.rhosts", 0o4644),
        ("farm", 0o777),
    ] {
        mode(&host, path, how);
    }
    let all = told(&host, "file.");
    let has = |s: &str| assert!(all.contains(&s.to_owned()), "{s} is not in {all:#?}");
    has("file.accounts.mode=0666 /etc/passwd");
    has("file.accounts.owner=me /etc/passwd");
    has("file.accounts.group=us /etc/passwd");
    has("file.passwords.mode=0640 /etc/shadow");
    has("file.ssh-keys.mode=0600 /etc/ssh/ssh_host_rsa_key");
    has("file.home.mode=0755 /home/me for me");
    has("file.ssh-logins.mode=0700 /home/me/.ssh for me");
    has("file.ssh-logins.mode=0622 /home/me/.ssh/authorized_keys for me");
    has("file.trusted-hosts.mode=4644 /home/me/.rhosts");
    has("file.home.mode=0777 /farm for farm");
    assert!(
        all.iter()
            .all(|s| !s.contains("/far/") && !s.contains("/svc"))
    );
    assert!(all.iter().all(|s| !s.contains(".pub")));
    if uid != 0 {
        has("file.home.another-owner=me /farm for farm");
    }
    assert_eq!(told(&host, "mount"), ["mount.tmp=rw,nosuid,nodev /tmp"]);
    std::fs::remove_file(host.0.join("proc/1/mounts")).unwrap();
    assert_eq!(
        told(&host, "mount"),
        ["mount.shm=?", "mount.tmp=?", "mount.var-tmp=?"]
    );
}

#[test]
fn the_kernel_is_told_as_it_runs_and_which_modules_it_may_load() {
    let host = host("kernel");
    host.with("proc/sys/kernel/randomize_va_space", "2\n");
    host.with("proc/sys/kernel/osrelease", "6.8.0\n");
    host.with("proc/cmdline", "ro quiet mitigations=off\n");
    host.with(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        [6, 0, 0, 0, 1],
    );
    std::fs::create_dir_all(host.0.join("sys/module/sctp")).unwrap();
    assert_eq!(
        told(&host, "module"),
        [
            "module.cramfs=?",
            "module.dccp=?",
            "module.firewire-core=?",
            "module.rds=?",
            "module.sctp=loaded",
            "module.tipc=?",
            "module.usb-storage=?"
        ]
    );
    let below = "lib/modules/6.8.0/kernel";
    host.with(&format!("{below}/net/dccp/dccp.ko.zst"), "");
    host.with(&format!("{below}/net/rds/rds.ko"), "");
    host.with(&format!("{below}/net/tipc/tipc.ko.xz"), "");
    host.with(
        &format!("{below}/drivers/usb/storage/usb-storage.ko.gz"),
        "",
    );
    host.with(
        "etc/modprobe.d/a.conf",
        "install usb_storage /bin/false\nblacklist dccp\n# blacklist rds\ninstall tipc /sbin/modprobe -i tipc\n",
    );
    // The one in `etc` is there in its place.
    host.with("usr/lib/modprobe.d/a.conf", "blacklist rds\n");
    assert_eq!(
        told(&host, "module"),
        [
            "module.dccp=blocked",
            "module.rds=can be loaded",
            "module.sctp=loaded",
            "module.tipc=can be loaded",
            "module.usb-storage=blocked"
        ]
    );
    assert_eq!(
        told(&host, "kernel"),
        [
            "kernel.mitigations=off /proc/cmdline",
            "kernel.secure-boot=on"
        ]
    );
    assert_eq!(
        told(&host, "sysctl"),
        ["sysctl.kernel.randomize_va_space=2"]
    );
}

#[test]
fn what_protects_a_host_is_told_if_it_is_turned_on() {
    let host = host("services");
    let units = host.0.join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&units).unwrap();
    for unit in ["auditd.service", "nftables.service", "other.service"] {
        symlink("/usr/lib/systemd/system/x", units.join(unit)).unwrap();
    }
    symlink(
        "/dev/null",
        host.0.join("etc/systemd/system/nftables.service"),
    )
    .unwrap();
    std::fs::create_dir_all(host.0.join("run/systemd/system")).unwrap();
    host.with("etc/ufw/ufw.conf", "# ENABLED=yes\nENABLED=no\n");
    host.with(
        "etc/apt/apt.conf.d/20auto-upgrades",
        "APT::Periodic::Unattended-Upgrade \"1\";\n",
    );
    host.with("sys/fs/selinux/enforce", "0");
    host.with("usr/sbin/in.telnetd", "");
    assert_eq!(
        told(&host, "s"),
        [
            "systemd.there=yes",
            "service.audit=auditd.service",
            "service.confinement=selinux, which only watches",
            "server.open=telnet /usr/sbin/in.telnetd",
        ]
    );
    host.with("usr/bin/unattended-upgrade", "");
    host.with("etc/ufw/ufw.conf", "ENABLED=yes\n");
    host.with("sys/fs/selinux/enforce", "1");
    std::fs::create_dir_all(host.0.join("var/log/journal")).unwrap();
    assert_eq!(
        told(&host, "service"),
        [
            "service.audit=auditd.service",
            "service.firewall=ufw /etc/ufw/ufw.conf",
            "service.updates=unattended-upgrades /etc/apt/apt.conf.d/20auto-upgrades",
            "service.logs=systemd-journald /var/log/journal",
            "service.confinement=selinux",
        ]
    );
    host.with(
        "etc/apt/apt.conf.d/99off",
        "APT::Periodic::Unattended-Upgrade \"0\";\n",
    );
    host.with("etc/systemd/journald.conf", "[Journal]\nStorage=volatile\n");
    std::fs::remove_dir_all(host.0.join("sys/fs")).unwrap();
    host.with("sys/module/apparmor/parameters/enabled", "Y\n");
    assert_eq!(
        told(&host, "service"),
        [
            "service.audit=auditd.service",
            "service.firewall=ufw /etc/ufw/ufw.conf",
            "service.confinement=apparmor",
        ]
    );
}

/// The hub's own test compares its checks with the same page, so a name that
/// is changed here alone does not leave a check that finds nothing.
#[test]
fn what_is_told_is_what_the_documentation_says() {
    let doc = include_str!("../../../../../../doc/checks.md");
    let (_, doc) = doc.split_once("## What the agent tells of Linux").unwrap();
    let (doc, _) = doc
        .split_once("## What the agent tells of Windows")
        .unwrap();
    let mut known: Vec<String> = { doc.lines() }
        .filter_map(|l| l.strip_prefix("| `")?.split_once('`'))
        .map(|(name, _)| name.to_owned())
        .filter(|name| name.contains('.'))
        .collect();
    let mut told: Vec<String> = Vec::new();
    told.extend(sshd::TOLD.iter().map(|n| format!("sshd.{n}")));
    told.extend(kernel::TOLD.iter().map(|n| format!("sysctl.{n}")));
    told.extend(kernel::MODULES.iter().map(|(n, _)| format!("module.{n}")));
    told.extend(accounts::DEFAULTS.iter().map(|n| format!("login.{n}")));
    for (kind, _) in files::FILES.iter().chain(&[("ssh-keys", &[][..])]) {
        told.extend(["mode", "owner", "group"].map(|w| format!("file.{kind}.{w}")));
    }
    let named = { pam::MODULES.iter().chain(pam::OPTIONS) }
        .chain(files::MOUNTS)
        .map(|(_, name)| *name);
    let named = named.chain(services::SERVICES.iter().map(|(name, _)| *name));
    told.extend(named.map(str::to_owned));
    // What stands in the code as it is.
    let code = [
        include_str!("mod.rs"),
        include_str!("sshd.rs"),
        include_str!("sudo.rs"),
        include_str!("accounts.rs"),
        include_str!("pam.rs"),
        include_str!("kernel.rs"),
        include_str!("services.rs"),
    ];
    let code = code.map(|c| c.replace("\\\\", ""));
    let code = code.map(|c| c.replace("'\"'", "").replace("\\\"", ""));
    for name in code.iter().flat_map(|c| c.split('"').skip(1).step_by(2)) {
        let of = ["linux.", "sshd.", "sudo.", "account.", "pam.", "su."];
        let of = of
            .iter()
            .chain(&["kernel.", "systemd.", "service.", "server."]);
        let is_name = { of.clone() }.any(|o| name.starts_with(o));
        if is_name && !name.contains(['{', '/']) && !kernel::TOLD.contains(&name) {
            told.push(name.to_owned());
        }
    }
    for kind in ["home", "ssh-logins"] {
        told.extend(["mode", "another-owner"].map(|w| format!("file.{kind}.{w}")));
    }
    for all in [&mut known, &mut told] {
        all.sort_unstable();
        all.dedup();
    }
    let only = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter().filter(|n| !b.contains(n)).cloned().collect()
    };
    let none = (Vec::new(), Vec::new());
    assert_eq!((only(&told, &known), only(&known, &told)), none);
}
