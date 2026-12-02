---
difficulty: Easy
date: 2026-11-19
summary: A Silverpeas auth-bypass CVE and an IDOR leak SSH creds; group membership and a reused DB password climb to root.
tags: [web, silverpeas, cve, idor, privesc, password-reuse]
---

# Silver Platter

"Hack Smarter Security" claim their web server is unbeatable. The goal is to break into it, find the hidden flags, and own the box. The brief also warns that the password policy rejects anything in `rockyou.txt` — so brute-forcing against that list is a dead end by design, and the way in is a logic/CVE flaw, not a weak password.

## Recon

A full port scan, then a version scan on what's open:

| Port | Service | Version / notes |
|------|---------|-----------------|
| 22   | ssh       | OpenSSH 8.9p1 (Ubuntu) |
| 80   | http      | nginx 1.18.0 — "Hack Smarter Security" |
| 8080 | http-proxy| **Silverpeas 6.3.1** (login at `/silverpeas/defaultLogin.jsp`) |

The OpenSSH and nginx versions are either impractical or backported-patched, so the bug lives in **Silverpeas**. The port-80 contact section (`/#contact`) also leaks a username, `scr1ptkiddy`, and names the product.

## Foothold — CVE-2024-36042 (auth bypass)

Silverpeas before 6.3.5 has an authentication bypass (CVE-2024-36042, CVSS 9.8): if you submit the login request with the **`Password` parameter removed entirely**, authentication succeeds.

```
POST /silverpeas/AuthenticationServlet
Login=scr1ptkiddy&DomainId=0
```

The server responds `302` with `Set-Cookie: svpLogin=scr1ptkiddy` — an authenticated session for the username leaked on the public page.

## IDOR in SilverMail → SSH creds

Inside Silverpeas, the SilverMail feature reads messages via `ReadMessage.jsp?ID=N`. There is no per-user ownership check, so walking the IDs reads anyone's mail. Message `ID=6`, from the Administrateur with the subject "SSH", contains login credentials for the user **`tim`**.

```
ssh tim@10.113.141.80      # password from SilverMail ID=6 (redacted)
cat ~/user.txt      # user flag
```

User flag:

```
THM{redacted}
```

> **Finding #1 — CVE-2024-36042 auth bypass.** Fix: upgrade Silverpeas to ≥ 6.3.5 and restrict exposure of `AuthenticationServlet`.
>
> **Finding #2 — IDOR in SilverMail.** Fix: enforce per-user authorization on message access (owner must equal the session user).

## Privilege escalation — adm → logs → password reuse

`id` shows `tim` is in the **`adm`** group, which can read `/var/log`. The rotated auth log `/var/log/auth.log.2` captured the box's setup commands, and those leak two things:

- another user, **`tyler`**, running `sudo ... /usr/bin/su` — so tyler has sudo rights;
- a `docker run` line passing a database password as an environment variable (`POSTGRES_PASSWORD` / `DB_PASSWORD`).

That DB password was **reused** as tyler's Linux password:

```bash
su tyler              # reuses the DB password from auth.log (redacted)
id                    # ... 27(sudo) ...
sudo cat /root/root.txt
```

Root flag:

```
THM{redacted}
```

> One transcription note that cost time: the leaked DB password ends in a trailing `/`. The `/` is part of the value, not a delimiter — dropping it gives "Authentication failure." Copy leaked secrets exactly, trailing punctuation included.

(tyler is also in the `lxd` group, so an lxd/lxc image privesc is an alternative route to root. sudo was faster.)

> **Finding #3 — Secrets in logs + password reuse + over-privileged user.**

## The full path, in one line

`/#contact` leaks `scr1ptkiddy` → CVE-2024-36042 auth bypass (omit the Password field) → SilverMail IDOR (`ReadMessage.jsp?ID=6`) leaks `tim`'s SSH creds → `tim ∈ adm` reads `/var/log/auth.log.2` → DB password in a `docker run` line, reused for `tyler` → `tyler ∈ sudo` → root.

## Remediation

- **Upgrade Silverpeas** to ≥ 6.3.5 to close the auth bypass; limit who can reach the login servlet.
- **Enforce object-level authorization** on SilverMail messages so a user can only read their own.
- Don't expose internal usernames or product/version details on a public page.
- **Never pass secrets as command-line arguments** — they end up in process listings and logs. Use env-files or a secrets manager, and restrict `adm` group membership.
- **Unique passwords per account and service**; don't reuse a service/DB password for an interactive login.
- Apply **least privilege**: tyler's full sudo and `lxd` membership are both more than the role needs.
