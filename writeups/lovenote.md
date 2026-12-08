---
difficulty: Easy
date: 2026-12-08
summary: A "PKI" messaging app derives every user's RSA key from their username — recompute the admin's key and forge a signature.
tags: [crypto, rsa, web, signature-forgery]
---

# LoveNote

LoveNote bills itself as a "professional PKI-based messaging platform for Valentine's Day" where every message is signed with RSA and verified by the system, so that "no message can be forged, no identity faked." The brief hints that an internal leak suggests the platform is **trusting something it shouldn't**. The objective, telegraphed by the lab machine's name (`LoveNote_fix_admin_signature`), is to forge a message that verifies as the **admin**.

It's a Flask app on `http://10.112.191.197:5000`.

## Recon

Content discovery with gobuster maps the app:

```
gobuster dir -u http://10.112.191.197:5000 \
  -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x py,txt,html -t 100
```

| Path | Notes |
|------|-------|
| `/login` `/register` | auth |
| `/dashboard` `/messages` `/compose` | the messaging UI (inbox / sent / public board) |
| `/verify` | **verify a signature**: takes a sender username, message content, and a hex signature |
| `/debug` | **development log endpoint — left exposed** |

Two things stand out: `/verify` is a public oracle that checks a signature against a claimed sender's public key, and `/debug` has no business being reachable.

The app describes its own crypto on the "How It Works" page: registration auto-generates a per-user RSA keypair, messages are hashed with SHA-256 and signed with the private key, and anyone can verify a message against the sender's published public key. `/compose` is a dead end for impersonation — it carries no signature in the request, so the server signs messages itself as whoever you're logged in as. The forgery has to go through `/verify`.

## The /debug leak

`/debug` dumps the key-generation service's logs, and they give the whole game away:

```
Development mode: ENABLED
Using deterministic key generation
Seed pattern: {username}_lovenote_2026_valentine

[DEBUG] Seed hashed using SHA256 to produce large numeric material
[DEBUG] Prime p: converting SHA256(seed) to an integer, then next prime
[DEBUG] Prime q: SHA256(seed + b"pki"), to an integer, then next prime
RSA modulus generated from p × q
RSA-2048 key pair successfully constructed
```

So the keys aren't random at all. Each user's private key is a pure function of their **username**:

- `p = next_prime( int(SHA256(f"{username}_lovenote_2026_valentine")) )`
- `q = next_prime( int(SHA256(f"{username}_lovenote_2026_valentine" + b"pki")) )`
- `n = p·q`, `e = 65537`

And despite the "RSA-2048" label, a SHA-256 seed yields a modulus of only ~**508 bits**. The size barely matters here, though — you don't need to factor anything when you can regenerate the private key directly.

## Verifying the algorithm

Register a throwaway account first (call it `tester`). Its profile exposes the account's own keypair, so you can check the derivation against a key you know is real. A short script reproduces it:

```python
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

def is_prime(n):
    if n < 2: return False
    for x in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % x == 0: return n == x
    d, r = n-1, 0
    while d % 2 == 0: d//=2; r+=1
    for a in (2,3,5,7,11,13,17,19,23,29,31,37):
        y = pow(a,d,n)
        if y in (1,n-1): continue
        for _ in range(r-1):
            y = y*y % n
            if y == n-1: break
        else: return False
    return True

def next_prime(n):
    while not is_prime(n): n += 1
    return n

def key_for(username):
    s = f"{username}_lovenote_2026_valentine".encode()
    p = next_prime(int.from_bytes(hashlib.sha256(s).digest(), 'big'))
    q = next_prime(int.from_bytes(hashlib.sha256(s + b"pki").digest(), 'big'))
    e = 65537; n = p*q; d = pow(e, -1, (p-1)*(q-1))
    return rsa.RSAPrivateNumbers(p, q, d, d%(p-1), d%(q-1), pow(q,-1,p),
                                 rsa.RSAPublicNumbers(e, n)).private_key()
```

The `p` and `q` derived for `tester` match the private key the app issued it exactly — and `tester`'s published public key is the same modulus. The algorithm is confirmed, which means `key_for("admin")` gives us the admin's real private key.

## Pinning the signature scheme

The one subtlety: the "How It Works" text says the SHA-256 hash is "encrypted with your private key," which sounds like textbook RSA or PKCS#1 v1.5 — but neither verifies. Rather than guess, use `/verify` as an oracle with the `tester` key (which is known-good). Sign the message `hi` under each candidate scheme and submit it as sender `tester`:

| Scheme | Result |
|--------|--------|
| PKCS#1 v1.5 over SHA-256(message) | ✗ invalid |
| raw RSA over the SHA-256 digest | ✗ invalid |
| raw RSA over the hex-digest string | ✗ invalid |
| raw RSA over the message (no hash) | ✗ invalid |
| hashing `sender+message` variants | ✗ invalid |
| **RSA-PSS (SHA-256, MGF1-SHA256)** over the message | ✓ **valid** |

So the real scheme is **RSA-PSS**, over the message content only. Testing against a key you control is the clean way to settle this — no guessing against the admin account.

## Forging the admin signature

With the scheme and the admin private key in hand, signing is two lines:

```python
from cryptography.hazmat.primitives.asymmetric.padding import PSS, MGF1
from cryptography.hazmat.primitives import hashes

msg = b"hi"
sig = key_for("admin").sign(msg, PSS(mgf=MGF1(hashes.SHA256()),
                                     salt_length=PSS.MAX_LENGTH), hashes.SHA256())
print(sig.hex())
```

Submit it at `/verify`:

- **Sender Username:** `admin`
- **Message Content:** `hi`
- **Digital Signature (Hex):** *the hex from above*

`/verify` returns **Signature Valid — System Administrator (@admin)**, and with it the flag:

```
THM{redacted}
```

(PSS is randomised, so any fresh signature over the message works — the server only checks it against admin's public key.)

## One-line path

`/debug` leaks that RSA keys are derived from `{username}_lovenote_2026_valentine` → recompute the admin's private key from the username → sign a message with RSA-PSS → `/verify` validates it as admin → flag.

## Why it worked, and how to fix it

- **Deterministic, guessable key material.** Seeding a keypair from a public value (a username plus a hardcoded string) means anyone can regenerate anyone's private key. Private keys must come from a CSPRNG, never from predictable input.
- **Undersized keys.** A SHA-256 seed produces a ~508-bit modulus while the UI advertises RSA-2048. Generate keys at ≥2048 bits and assert the size at creation.
- **A debug endpoint in production.** `/debug` published the exact key-derivation algorithm. Diagnostics like this should be disabled in production or locked behind authentication.

The flag says it best: *predictable seeds break hearts.*
