---
difficulty: Medium
date: 2026-12-08
summary: A dog-matching site treats an MD5 hash as a photo's identity; a precomputed MD5 collision pair forges a match.
tags: [web, md5, hash-collision, crypto, file-upload]
---

# When Hearts Collide

"Matchmaker" pairs you with your ideal dog by comparing **MD5 fingerprints**: upload a photo, and if its hash is identical to a pup already on the site, the algorithm "wags its glittering tail" and declares a match. The brief sells the transparency as romance — *"cosmic serendipity disguised as a cryptographic checksum."* That checksum is the whole bug: MD5 is collision-broken, so two different files can share one hash, and a match is just an engineered hash collision.

## Recon

| Port | Service | Version / notes |
|------|---------|-----------------|
| 22   | ssh  | OpenSSH 9.6p1 (Ubuntu) |
| 80   | http | nginx — the "Matchmaker" app |

Only SSH and the web app. SSH is current and not the way in, so everything happens on port 80. Walking the app surfaces a small set of routes:

| Path | Notes |
|------|-------|
| `/` | landing page + the photo upload form (field `file`) |
| `POST /` | upload endpoint → redirects to `/upload_success/<uuid>`, or shows **"Already uploaded"** if that MD5 already exists |
| `/upload_success/<uuid>` | result page — tells you whether you matched a pup |
| `/view/<uuid>` | a dog's profile page (`/view/` with no UUID → 404 "Profile not found") |
| `/<uuid>.jpg` | the raw image, served from the web root |

Two facts shape the attack. First, uploads and profiles are addressed by **random UUIDv4** — ~122 bits of entropy, so there is no enumerating `/view/<uuid>` to find the pups; the app has to hand you a match itself. Second, the upload form doesn't appear to validate image content at all: an empty (0-byte) PNG uploads happily, and its stored hash is the universal empty-input MD5 `d41d8cd98f00b204e9800998ecf8427e`.

## The matching logic

The site's "How we pair humans with dogs" copy states the rule plainly: it compares your photo's MD5 to every dog snapshot, and an **identical hash is a match**. The obvious move — download the example pup and re-upload it — doesn't work: identical bytes are **deduplicated**, and you get "Already uploaded" instead of a match.

So a match needs a file that is **byte-different but MD5-identical** to one already stored. That rules out the two naive routes:

- **Re-uploading a dog's exact bytes** → deduped, not a match.
- **Forging a second file with the same hash as an *existing* dog** → that's a second-preimage attack, which MD5 is still safe against. Infeasible.

What *is* feasible is bringing **both halves of the collision yourself**: upload file A so it becomes a profile, then upload file B, which differs from A byte-for-byte but shares A's MD5. The app sees a hash it already has, on a file it hasn't seen — and calls it love.

## Foothold — a precomputed MD5 collision pair

No collision tool (`fastcoll`, `hashclash`) was needed. The classic **Wang et al.** collision gives two 128-byte blocks that are different yet share the MD5 `79054025255fb1a26e4bc422aef54eb4`. Since the app doesn't check image content, raw blobs with a `.png` name are accepted as-is:

```bash
cat > b1.hex <<'EOF'
d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89
55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b
d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0
e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70
EOF
cat > b2.hex <<'EOF'
d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89
55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b
d8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0
e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70
EOF
xxd -r -p b1.hex A.png
xxd -r -p b2.hex B.png

md5sum A.png B.png   # both -> 79054025255fb1a26e4bc422aef54eb4
cmp A.png B.png      # "differ" -> different bytes, same hash
```

Upload **A.png** first — it registers as a profile. Then upload **B.png**: same MD5, different bytes, so instead of "Already uploaded" the site returns *It's a match!* and reveals the flag.

```
THM{redacted}
```

## The full path, in one line

Upload form hashes photos with **MD5** and treats the hash as identity → identical bytes are deduped, so a match needs same-hash-different-bytes → upload the two halves of a known **MD5 collision pair** (A registers, B "matches" A) → flag.

## Remediation

- **Don't use MD5 (or any broken hash) as a content identity or dedup key.** MD5 collisions are trivially generated; SHA-256 is the minimum, and even then a hash collision shouldn't be allowed to equate two distinct uploads.
- **Compare images by actual content**, not a single checksum. If the point is "is this the same photo," a perceptual/byte comparison is appropriate; a cryptographic fingerprint only answers "are these the same bytes," and badly when the primitive is broken.
- **Validate uploads**: enforce real image magic bytes and re-encode server-side, so arbitrary 128-byte blobs can't pose as photos in the first place.
