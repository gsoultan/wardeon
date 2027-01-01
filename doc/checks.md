# Checks of how hosts are set up

Wardeon checks how each host is set up against what is good practice, and gives
each a score. The checks it ships are in `checks/linux.yml`. This page says how
to write your own, and which settings there are to ask for.

## A check of your own

Put a file that ends with `.yml` into a folder, name the folder in
`WARDEON_HUB_CHECKS`, and restart the hub. One with the `id` of a built-in check
takes its place. If a check makes no sense, the log of the hub says why, and the
others are used.

```yaml
id: our-ssh-port
title: SSH listens where we expect it
area: SSH
level: low
controls: [CM-6]
why: >-
  Our firewall lets only this port through.
fix: >-
  Set "Port 2222" in /etc/ssh/sshd_config and reload the SSH server.
applies: [sshd.there]
expect:
  - {setting: sshd.port, unset: 22, is: [2222]}
```

| Key | What it is |
| --- | --- |
| `id` | Made of a to z, 0 to 9 and `-`. Risks are accepted by it, so keep it |
| `title` | What is so on a host that passes |
| `area` | What it is about. Checks of one area are shown with the same word |
| `level` | How bad it is to fail it: `low`, `medium`, `high` or `critical` |
| `why`, `fix` | What can happen, and what to do |
| `controls` | The controls of NIST SP 800-53 it is part of. May be left out |
| `applies` | What has to be so for the check to be about a host. A name alone means that the setting is there |
| `expect` | What has to be so for the host to pass: all of these |

Each of `applies` and `expect` is about one setting:

| Key | What it asks for |
| --- | --- |
| `is`, `is-not` | One of these values, or none of them. Capitals do not matter |
| `at-least`, `at-most` | A number. Of a value such as `2m` or `1h30m`, its seconds |
| `mode` | The most rights a file may have, such as `640`. Fewer are right too |
| `has` | Words that are all in the value |
| `lacks` | What is nowhere in the value, in no part of a word |
| `present: yes`, `absent: yes` | That the setting is there, or that it is not |
| `unset` | What holds if the setting is not there. Without this, nobody knows |

`{any: [...]}` in `expect` holds a list of these, of which one is enough.

Some settings are there several times: one for each file or account. Then each
of them has to be right. If a setting could not be read, the host neither passes
nor fails.

## What the agent tells

The agent tells these settings and no others. It sends no file, and no password,
key or hash.

### The host and its accounts

| Setting | What it says |
| --- | --- |
| `linux.there` | `yes` on every Linux host |
| `sudo.there` | `yes` if the host has `sudo` |
| `sudo.no-password` | `yes` for each account or group that becomes root without a password |
| `sudo.logfile` | `yes` if `sudo` writes a log of its own |
| `sudo.pty` | Whether `sudo` runs programs in a terminal of their own: `yes` or `no` |
| `account.root-too` | `yes` for each account but root with the number 0 |
| `account.same-id` | `yes` for each account with the number of another |
| `account.no-password` | `yes` for each account that signs in without a password |
| `account.password-for-all` | `yes` for each account whose password is in `/etc/passwd` |
| `account.password-kept` | How the password of each account is kept: `yescrypt`, `sha512`, `md5`, `des` and so on |
| `login.ENCRYPT_METHOD` | How new passwords are kept |
| `login.HOME_MODE` | The rights to new homes |
| `login.UMASK` | What is taken from the rights to new files |
| `pam.there` | `yes` if sign-ins are decided by PAM |
| `password.quality` | The module that checks a new password, such as `pam_pwquality` |
| `password.history` | The module that refuses old passwords |
| `login.lockout` | The module that locks an account after wrong passwords |
| `password.quality.minlen` | How long a new password has to be |
| `password.quality.minclass` | How many kinds of characters it has to have |
| `password.quality.dictcheck` | Whether it is looked up in a dictionary |
| `login.lockout.deny` | After how many wrong passwords an account is locked |
| `login.lockout.seconds` | For how long |
| `su.limited` | The module that lets only some accounts use `su` |

### The SSH server

These are the names of `sshd_config` in lower case. What stands below `Match` is
told with what it is for.

| Setting | What it says |
| --- | --- |
| `sshd.there` | `yes` if the host has an SSH server |
| `sshd.allowagentforwarding` | The value of this name |
| `sshd.allowgroups` | The value of this name |
| `sshd.allowtcpforwarding` | The value of this name |
| `sshd.allowusers` | The value of this name |
| `sshd.authenticationmethods` | The value of this name |
| `sshd.ciphers` | The value of this name |
| `sshd.clientalivecountmax` | The value of this name |
| `sshd.clientaliveinterval` | The value of this name |
| `sshd.disableforwarding` | The value of this name |
| `sshd.gatewayports` | The value of this name |
| `sshd.hostbasedauthentication` | The value of this name |
| `sshd.ignorerhosts` | The value of this name |
| `sshd.kbdinteractiveauthentication` | The value of this name |
| `sshd.kexalgorithms` | The value of this name |
| `sshd.logingracetime` | The value of this name |
| `sshd.loglevel` | The value of this name |
| `sshd.macs` | The value of this name |
| `sshd.maxauthtries` | The value of this name |
| `sshd.maxsessions` | The value of this name |
| `sshd.maxstartups` | The value of this name |
| `sshd.passwordauthentication` | The value of this name |
| `sshd.permitemptypasswords` | The value of this name |
| `sshd.permitrootlogin` | The value of this name |
| `sshd.permituserenvironment` | The value of this name |
| `sshd.port` | The value of this name |
| `sshd.pubkeyauthentication` | The value of this name |
| `sshd.strictmodes` | The value of this name |
| `sshd.usepam` | The value of this name |
| `sshd.x11forwarding` | The value of this name |

### Files and folders

| Setting | What it says |
| --- | --- |
| `file.accounts.mode` | The rights to `/etc/passwd` and `/etc/group`, and their copies |
| `file.accounts.owner` | Who owns `/etc/passwd` and `/etc/group`, and their copies |
| `file.accounts.group` | The group of `/etc/passwd` and `/etc/group`, and their copies |
| `file.passwords.mode` | The rights to `/etc/shadow` and `/etc/gshadow`, and their copies |
| `file.passwords.owner` | Who owns `/etc/shadow` and `/etc/gshadow`, and their copies |
| `file.passwords.group` | The group of `/etc/shadow` and `/etc/gshadow`, and their copies |
| `file.sudo.mode` | The rights to `/etc/sudoers` and what is in `/etc/sudoers.d` |
| `file.sudo.owner` | Who owns `/etc/sudoers` and what is in `/etc/sudoers.d` |
| `file.sudo.group` | The group of `/etc/sudoers` and what is in `/etc/sudoers.d` |
| `file.ssh.mode` | The rights to `/etc/ssh/sshd_config` |
| `file.ssh.owner` | Who owns `/etc/ssh/sshd_config` |
| `file.ssh.group` | The group of `/etc/ssh/sshd_config` |
| `file.ssh-keys.mode` | The rights to the SSH server's own keys |
| `file.ssh-keys.owner` | Who owns the SSH server's own keys |
| `file.ssh-keys.group` | The group of the SSH server's own keys |
| `file.cron.mode` | The rights to `/etc/crontab` and the folders of cron |
| `file.cron.owner` | Who owns `/etc/crontab` and the folders of cron |
| `file.cron.group` | The group of `/etc/crontab` and the folders of cron |
| `file.start.mode` | The rights to the configuration of GRUB |
| `file.start.owner` | Who owns the configuration of GRUB |
| `file.start.group` | The group of the configuration of GRUB |
| `file.trusted-hosts.mode` | The rights to `/etc/hosts.equiv` and each `.rhosts` |
| `file.trusted-hosts.owner` | Who owns `/etc/hosts.equiv` and each `.rhosts` |
| `file.trusted-hosts.group` | The group of `/etc/hosts.equiv` and each `.rhosts` |
| `file.home.mode` | The rights to the home of each account that can sign in |
| `file.home.another-owner` | Who owns it, if that is not the account and not root |
| `file.ssh-logins.mode` | The rights to the `.ssh` folder and the list of keys of each account |
| `file.ssh-logins.another-owner` | Who owns them, if that is not the account and not root |
| `mount.shm` | How `/dev/shm` is mounted |
| `mount.tmp` | How `/tmp` is mounted, if it is a file system of its own |
| `mount.var-tmp` | The same of `/var/tmp` |

### The kernel

Of each part of the kernel: `blocked`, `loaded` or `can be loaded`. It is not
told if the host does not have it.

| Setting | What it says |
| --- | --- |
| `sysctl.fs.protected_fifos` | The value of this name |
| `sysctl.fs.protected_hardlinks` | The value of this name |
| `sysctl.fs.protected_regular` | The value of this name |
| `sysctl.fs.protected_symlinks` | The value of this name |
| `sysctl.fs.suid_dumpable` | The value of this name |
| `sysctl.kernel.dmesg_restrict` | The value of this name |
| `sysctl.kernel.kptr_restrict` | The value of this name |
| `sysctl.kernel.randomize_va_space` | The value of this name |
| `sysctl.kernel.sysrq` | The value of this name |
| `sysctl.kernel.unprivileged_bpf_disabled` | The value of this name |
| `sysctl.kernel.yama.ptrace_scope` | The value of this name |
| `sysctl.net.ipv4.conf.all.accept_redirects` | The value of this name |
| `sysctl.net.ipv4.conf.all.accept_source_route` | The value of this name |
| `sysctl.net.ipv4.conf.all.forwarding` | The value of this name |
| `sysctl.net.ipv4.conf.all.log_martians` | The value of this name |
| `sysctl.net.ipv4.conf.all.rp_filter` | The value of this name |
| `sysctl.net.ipv4.conf.all.secure_redirects` | The value of this name |
| `sysctl.net.ipv4.conf.all.send_redirects` | The value of this name |
| `sysctl.net.ipv4.conf.default.accept_redirects` | The value of this name |
| `sysctl.net.ipv4.conf.default.accept_source_route` | The value of this name |
| `sysctl.net.ipv4.conf.default.rp_filter` | The value of this name |
| `sysctl.net.ipv4.conf.default.send_redirects` | The value of this name |
| `sysctl.net.ipv4.icmp_echo_ignore_broadcasts` | The value of this name |
| `sysctl.net.ipv4.icmp_ignore_bogus_error_responses` | The value of this name |
| `sysctl.net.ipv4.tcp_syncookies` | The value of this name |
| `sysctl.net.ipv6.conf.all.accept_redirects` | The value of this name |
| `sysctl.net.ipv6.conf.all.accept_source_route` | The value of this name |
| `sysctl.net.ipv6.conf.all.disable_ipv6` | The value of this name |
| `sysctl.net.ipv6.conf.default.accept_redirects` | The value of this name |
| `sysctl.net.ipv6.conf.default.accept_source_route` | The value of this name |
| `kernel.mitigations` | What the kernel was told of the flaws of processors when it started |
| `kernel.secure-boot` | `on` or `off`, where there is such a thing |
| `module.cramfs` | The value of this name |
| `module.dccp` | The value of this name |
| `module.firewire-core` | The value of this name |
| `module.rds` | The value of this name |
| `module.sctp` | The value of this name |
| `module.tipc` | The value of this name |
| `module.usb-storage` | The value of this name |

### What protects the host

| Setting | What it says |
| --- | --- |
| `systemd.there` | `yes` if systemd runs the host |
| `service.audit` | The audit service, if it is on |
| `service.clock` | What keeps the clock right, if it is on |
| `service.firewall` | The firewall, if it is on |
| `service.logs` | What keeps logs over a restart |
| `service.updates` | What installs updates by itself, if it is on |
| `service.confinement` | `selinux`, `apparmor`, or `selinux, which only watches` |
| `server.open` | Each server here that sends passwords for all to read: `finger`, `nis`, `rsh`, `telnet`, `tftp` |
