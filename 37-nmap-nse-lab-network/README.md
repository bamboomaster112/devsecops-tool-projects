# 37 · Nmap and NSE: Map Your Own Lab Network

> The lab builds a small network of four hosts: a web server with a forgotten debug server, an FTP server, a Redis cache and an SSH bastion. Nmap finds the hosts, every open port and what runs on it. Five NSE scripts then show what each service gives away: anonymous FTP, Redis answering without a password, password logins on the bastion, a directory listing and the nginx version. After the fixes, the same scan comes back quiet.

| | |
|---|---|
| Tool | Nmap 7.97 with the Nmap Scripting Engine (612 scripts) |
| Run | `./37-nmap-nse-lab-network/run.sh` |
| Builds on | Practical DevSecOps CDP 6.3 |
| Result | 14 checks |

## Did you know?

- Nmap was first released in 1997 by Gordon Lyon (Fyodor). The Nmap Scripting Engine (NSE) runs Lua scripts against the services Nmap finds.
- Every NSE script has categories, such as `safe`, `intrusive`, `auth` or `exploit`. `nmap --script-help <name>` shows them before you run anything.
- On a local network, `nmap -sn` finds hosts with ARP requests, which every host must answer, even one whose firewall drops ping.
- Scan only networks you own or have written permission to test. This lab scans nothing but its own containers.

## The idea

| Step | What happens |
|---|---|
| 0 | A Docker network with four hosts: web, files, cache and bastion |
| 1 | `nmap -sn`: 4 hosts up |
| 2 | `nmap -sS -sV -p-`: 5 open ports with products and versions, including a debug server on 8000 |
| 3 | Five NSE scripts: anonymous FTP, Redis INFO without a password, password SSH, a directory listing, the nginx version |
| 4 | Fix the four hosts and scan again: port 8000 is closed and the scripts find nothing to report |

## Files

- `run.sh`: creates the network `kbx-lab37` (192.168.237.0/24), writes each host's config in a vulnerable and a fixed form, runs the scans and removes everything at the end.
- On some kernels vsftpd 3.0.5 crashes on Nmap's version probes. The files host restarts it in a loop, and the run notes how many times it crashed: a reminder that a scan can take down a fragile service.
- `nmap.Dockerfile`: Nmap and its NSE scripts from Alpine's packages. The scanner joins the lab network as 192.168.237.99.
- `target.Dockerfile`: one Alpine image with nginx, Python, vsftpd, Redis and OpenSSH; each host runs one service from it.
- `nmap_report.py`: turns Nmap's XML output into a short table and a JSON summary for the checks.

## Walkthrough

### Step 0: The network

| Host | Address | Service as found |
|---|---|---|
| web | 192.168.237.10 | nginx on 80 with `server_tokens on`, and a Python debug server on 8000 serving a folder with `backup.sql` |
| files | 192.168.237.20 | vsftpd on 21 with anonymous login and a `pub` folder |
| cache | 192.168.237.30 | Redis on 6379 with protected mode off and no password |
| bastion | 192.168.237.40 | OpenSSH on 22 with password login and root login allowed |

### Step 1: Which hosts are up?

`nmap -sn` on the subnet, without the gateway and the scanner, finds the four hosts. It sends no port probes.

### Step 2: Every port, and what is listening

`nmap -sS -sV -p- --open` checks all 65,535 TCP ports on each host and asks each open port what it is. It finds 5 open ports: nginx 1.28.3, the Python debug server, vsftpd 3.0.5, Redis 8.0.4 and OpenSSH 10.0. The debug server on 8000 is the one nobody listed in the design.

### Step 3: What the services give away

The script categories come first: `ftp-anon`, `http-title` and `redis-info` are safe; `ssh-auth-methods` is in the `auth` and `intrusive` categories because it starts a login to ask which methods the server offers. The scripts report:

- `ftp-anon`: anonymous FTP login allowed, with the folder listing.
- `redis-info`: the Redis version, the host's kernel, the process ID and more, all without a password.
- `ssh-auth-methods`: `publickey` and `password`.
- `http-title` on 8000: "Directory listing for /".
- `http-server-header` on 80: `nginx/1.28.3`.

### Step 4: Fix and scan again

The fixes: no debug server and `server_tokens off` on web, no anonymous login on files, `requirepass` on cache, and keys only with no root login on bastion. The same scans show port 8000 closed, no anonymous FTP, no Redis information, `publickey` only and a bare `nginx` header.

`-sV` still names nginx and OpenSSH from how they answer. Hiding a version string slows an attacker down; it does not hide the product, so patching still matters.

## Results

- 4 hosts, 5 open ports and 5 script findings before the fix.
- 4 open ports and no script findings after it.
- XML reports and JSON summaries for each scan in `out/`.

## How this makes you safer

- You know what is really listening on your network, including services nobody wrote down.
- NSE turns "port 6379 is open" into "Redis answers anyone", which is what decides the priority.
- A scan after each change shows that the fix took effect.
- Saving the XML from each scan lets you compare them over time and spot new ports.

## Try this next

1. Run `nmap --script "default and safe"` on the fixed hosts and compare with the five scripts used here.
2. Add `-sU --top-ports 20` to look at UDP, and see how much slower it is.
3. Use `nmap --script ssh2-enum-algos -p 22 192.168.237.40` to list the bastion's key exchange and cipher algorithms.
4. Save each scan's XML and write a cron job that alerts when a new open port appears.
