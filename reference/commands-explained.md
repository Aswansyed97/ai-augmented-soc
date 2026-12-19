# Every Command in This Lab, Explained

This is a reference for every command I ran to build the lab, grouped by the machine I ran it on.
For each one: what it does, and what the important flags mean. If you clone this lab and get stuck
on a command, it's explained here.

For the Splunk search-bar language (SPL), see [splunk-spl-explained.md](splunk-spl-explained.md).

---

## Attacker - Kali Linux

### NetExec (the attack)

```bash
nxc smb 192.168.x.x -u users.txt -p 'Fall2026!' --continue-on-success
```

`nxc` (NetExec, the successor to CrackMapExec) is a Swiss-army knife for attacking network
services. Here it runs a password spray over SMB.

| Part | What it does |
|---|---|
| `nxc` | the NetExec tool |
| `smb` | the protocol module - talk to SMB on port 445 |
| `192.168.x.x` | the target (DC01's IP) |
| `-u users.txt` | a file of usernames to try, one per line |
| `-p 'Fall2026!'` | one password, tried against every username (the spray) |
| `--continue-on-success` | don't stop at the first valid login; keep going to find all of them |

### Check my own IP

```bash
ip a
```

Short for `ip address`. Lists every network interface and its IP. I use it to read `eth0`'s
`inet` line and confirm which subnet Kali is on. (The `ip` tool replaces the older `ifconfig`.)

### Test connectivity to the target

```bash
ping -c 3 192.168.x.x
```

Sends ICMP echo requests to check the host is reachable.

| Flag | What it does |
|---|---|
| `-c 3` | send only 3 packets, then stop (without it, ping runs forever) |

If this returns `Time to live exceeded` or 100% packet loss, the two machines aren't on the same
network. Replies with a `time=` value mean they can talk.

### Edit a file

```bash
nano users.txt
```

Opens the `nano` text editor. Inside nano: `Ctrl+O` then `Enter` saves (write Out), `Ctrl+X`
exits, `Ctrl+K` cuts the current line. I used it to create `users.txt` and to write the Python
scripts.

### Read a file

```bash
cat users.txt
```

Prints a file's contents to the screen. Quick way to confirm a file exists and has what I expect.

---

## SIEM - Splunk server (Ubuntu)

### Splunk service control

```bash
sudo /opt/splunk/bin/splunk start
sudo /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk restart
```

Start, stop, or restart Splunk. `sudo` runs the command as administrator (root), which Splunk's
service control needs.

### Make Splunk start on boot

```bash
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
```

| Part | What it does |
|---|---|
| `enable boot-start` | register Splunk to start automatically when the machine boots |
| `-user splunk` | run the service as the `splunk` user, not root (least privilege) |
| `-systemd-managed 1` | manage it through systemd (modern Linux service manager) |

### Check a service's boot/run state

```bash
systemctl is-enabled Splunkd
systemctl status Splunkd
```

`systemctl` controls systemd services. `is-enabled` prints `enabled` if it starts on boot;
`status` shows whether it's `active (running)` and which user it runs as.

### Turn on time sync

```bash
sudo timedatectl set-ntp true
```

Enables NTP (Network Time Protocol) so the clock stays accurate. Time sync matters in a SOC lab:
if the DC and the SIEM disagree on the time, event timelines don't line up and correlation breaks.

### Search inside a file

```bash
grep -n httpport /opt/splunk/etc/system/default/web.conf
```

`grep` finds lines matching a pattern in a file.

| Flag | What it does |
|---|---|
| `-n` | show the line number of each match |

---

## Victim - DC01 (Windows Server)

These run in Command Prompt (run it as Administrator for the service commands).

### Show the IP configuration

```cmd
ipconfig
```

Windows equivalent of `ip a`. The `IPv4 Address` line is the one I need. I used it to find DC01's
current IP after the network changed.

### Restart the Splunk forwarder

```cmd
net stop SplunkForwarder
net start SplunkForwarder
```

`net stop` / `net start` control a Windows service by name. I restarted the forwarder after editing
`outputs.conf` so it picked up the new Splunk server IP.

### Check a service's config

```cmd
sc.exe qc SplunkForwarder
```

`sc.exe` queries the Service Control Manager. `qc` = "query config." It shows `START_TYPE`
(`AUTO_START` means it starts on boot) and `SERVICE_START_NAME` (the account it runs as).

### Fix Windows time against a public source

```cmd
w32tm /config /manualpeerlist:"pool.ntp.org" /syncfromflags:manual /reliable:yes /update
w32tm /resync
```

`w32tm` is the Windows Time service tool.

| Part | What it does |
|---|---|
| `/config` | change the time configuration |
| `/manualpeerlist:"pool.ntp.org"` | use this public NTP server as the time source |
| `/syncfromflags:manual` | sync from the manual peer list above |
| `/reliable:yes` | mark this machine as a reliable time source (it's a DC) |
| `/update` | apply the changes |
| `/resync` | force an immediate time sync now |

### Open Active Directory Users and Computers

```cmd
dsa.msc
```

Run from `Win+R` or Command Prompt. Opens the AD management console where domain user accounts
live. I used it to find the real logon names (`sAMAccountName`) to put in `users.txt`.

---

## AI triage - Mac

### Install and run the local model

```bash
ollama pull llama3.2:3b
ollama run llama3.2:3b
```

`ollama` runs open-weight LLMs locally.

| Command | What it does |
|---|---|
| `ollama pull llama3.2:3b` | download the model (`3b` = 3 billion parameters, chosen to fit limited RAM) |
| `ollama run llama3.2:3b` | start an interactive chat with it (good for a quick test) |

Once pulled, the model also answers over a local REST API at `http://localhost:11434`, which is
what the Python scripts use.

### Test the Ollama API directly

```bash
curl http://localhost:11434/api/generate -d '{"model":"llama3.2:3b","prompt":"hi","stream":false}'
```

`curl` sends an HTTP request from the command line.

| Part | What it does |
|---|---|
| `-d '{...}'` | send this JSON as the POST body (`-d` = data; it also makes the request a POST) |
| `"stream":false` | return the whole answer at once instead of token by token |

I use this to confirm the model answers over the API before running the real script.

### Set the Splunk password as an environment variable

```bash
export SPLUNK_PASS='your-splunk-admin-password'
```

`export` puts a value into the shell's environment so a program can read it. The triage script
reads `SPLUNK_PASS` from here instead of having the password hardcoded, so the password never ends
up in the source code or on GitHub.

### Run the triage script

```bash
python3 triage_live.py
```

Runs the Python 3 script. `python3` (not `python`) makes sure it uses Python 3 on macOS.

---

## Splunk search bar (SPL)

Everything typed into Splunk's search bar is SPL, explained command by command in
[splunk-spl-explained.md](splunk-spl-explained.md): `index`, `EventCode`, the pipe `|`, `stats`,
`dc()`, `values()`, `eval`, `mvfilter`, `mvcount`, `where`, `table`, `sort`, and time ranges.
