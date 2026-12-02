---
difficulty: Easy
date: 2026-11-21
summary: Defuse a ransomware "decryptor" by recovering the RSA private key from a weak, leaked modulus.
tags: [crypto, rsa, factoring]
---

# Dark Matter

Hackfinity High School has been hit by DarkInjector's ransomware: its critical files are encrypted and a ransom note demands payment. The room drops you onto the victim desktop with two encrypted documents and a countdown timer. The objective is to recover the **RSA private key** and restore the files — an incident-response framing over what is really a crypto challenge.

Two hints come with the brief: the ransomware authors left **debugging** in their code, and that debug data is written to the **`/tmp` directory**.

## Recon

A full port scan of the target shows three services:

| Port | Service | Version / notes |
|------|---------|-----------------|
| 22   | ssh     | OpenSSH 9.6p1 (Ubuntu) |
| 80   | http    | WebSockify (Python) |
| 5901 | vnc     | VNC / RFB 3.8 |

Hitting port 5901 in a browser returns only an `RFB 003.008` banner — raw VNC. Port 80 returns `405 Method Not Allowed` on a plain `GET`. A version scan clears up what these are:

- **Port 80 (WebSockify)** and **port 5901 (VNC)** are the same thing — WebSockify is the noVNC proxy that tunnels the VNC desktop over a WebSocket so it can be rendered in the browser console. The `405` on `GET` is expected noVNC behaviour, not a bug.
- **OpenSSH 9.6p1** is a fully patched Ubuntu build. regreSSHion (CVE-2024-6387) touched this version range, but the packaged build carries the fix and there is no realistic remote path without credentials.

None of the three services is the attack surface. This is an **Easy crypto room**: the intended path is to use the provided desktop console and read the ransomware's own debug output from `/tmp`.

## The debug leak

On the desktop, the ransom note shows a countdown, a Bitcoin demand, and a **"Enter the decryption key"** field with a Decrypt button. Two encrypted files sit on the Desktop: `school_report.docx.enc` and `student_grades.docx.enc`.

Typing a junk key (`hi`) into the decrypt field raises a revealing error:

```
Invalid decryption key! invalid literal for int() with base 10: 'hi'
```

That stack-trace leak tells us the decrypt routine runs `int(key)` — so the expected key is a **number**, i.e. the RSA private exponent `d`, not a passphrase.

## The /tmp artifacts

Listing `/tmp` on the box shows three non-default files dropped by the ransomware:

```
dock-replace.log        (user)
encrypted_aes_key.bin   (root, 16 bytes)
public_key.txt          (root)
```

Reading them:

```
# public_key.txt
n=340282366920938460843936948965011886881
e=65537
```

`encrypted_aes_key.bin` is the 16-byte RSA-wrapped AES key, and `dock-replace.log` is a red herring (it only logs the desktop dock being swapped for the ransomware's). So this is **hybrid crypto**: the files are AES-encrypted, and the AES key is RSA-encrypted with the public key leaked above.

The win condition is right there — the public modulus `n` has been left on disk, and it is far too small.

## Breaking the key

`n` is only 39 digits (~128-bit). Real RSA uses 2048-bit or larger moduli; 128 bits is trivially factorable.

> **A transcription pitfall worth flagging:** an early pass copied `n` with two extra digits spliced in (41 digits), which factored into six small primes and produced a wrong `d`. Read the modulus carefully — the correct value is the 39-digit semiprime below. Copy-paste, don't retype.

Factoring the correct `n` gives two primes sitting just below 2⁶⁴ — the classic "close primes" CTF setup:

- `p = 18446744073709551533`  (2⁶⁴ − 83)
- `q = 18446744073709551557`  (2⁶⁴ − 59)
- check: `p × q == n` ✓

From there the private key falls out:

```
φ(n) = (p − 1)(q − 1)
d    = e⁻¹ mod φ(n)
```

A few lines of Python confirm it (`e·d ≡ 1 mod φ(n)`), yielding the private exponent `d`.

## Decrypt

Entering the recovered integer `d` into the ransom-note decrypt field restores both documents and reveals the flag:

```
THM{redacted}
```

## Why it worked, and how to fix it

The whole chain hangs on two mistakes by the "ransomware" author:

1. **Debug output left in production.** The `int(key)` traceback told us the key was an integer, and the `/tmp` drops handed us the public key material directly. Ship code with debug logging and key material stripped out.
2. **A hopelessly weak modulus.** A 128-bit RSA key built from two primes a hair under 2⁶⁴ factors in milliseconds. Use a modulus of at least 2048 bits, generated from independent random primes — never ones chosen close together.

The flag spells out the lesson: *don't leak your weak modulus.*
