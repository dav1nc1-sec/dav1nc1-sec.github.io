---
difficulty: Medium
date: 2026-12-06
summary: A promo .mp4 is really an MP4/ELF polyglot — carve the payload out of a free box, overwrite 64 bytes to wake an ELF, then reverse a rigged terminal Sokoban to read the flag.
tags: [forensics, reverse-engineering, polyglot, sokoban]
---

# SQ2: Box Office

The second room of the **2026 Advent of Cyber Sidequests**. You're handed a single file — `challenge.mp4` — and nothing else. It plays like an ordinary 46-second, 1080p clip, but the "video" is a lie: it's a polyglot that turns into a Linux executable, a rigged little terminal game called **RANSOMIT**, and the flag is whatever that game ends up showing on screen.

## Triage

Start with the boring questions — what is it, and does the metadata hide anything?

```
file challenge.mp4      # ISO Media, MP4 Base Media v1 [ISO 14496-12:2003]
ffprobe -show_format -show_streams challenge.mp4
exiftool challenge.mp4
```

A clean 1080p H.264 + AAC file, 46.12s. The only thing worth noting is the encoder tags (`Lavf62` / `Lavc62`) — it was (re)built deliberately with ffmpeg. `exiftool` and `ffprobe` turn up nothing useful: no stray comments, no hidden tags, just the standard container and stream fields.

## Finding the payload with `strings`

When metadata is clean, the next cheapest move is `strings` — and here it hands you the whole thing. A block of plain English plus a long hex run sits right at the end of the file:

```
strings -n 20 challenge.mp4 | tail        # long runs float the hidden text to the end
# or grep for the giveaway words:
strings challenge.mp4 | grep -iE 'ascend|elf|runes'
```

```
A video I leave for the fools who ascend,
but films become fangs when the first bytes you bend.
Strike the head from the reel, sixty-four runes overwrite,
and the elf beneath wakes to greet you tonight.
7f454c4602010100000000000000000002003e0001000000163ed60000000000de3d96...
```

That text isn't part of the video stream — it lives in a trailing `free` box. MP4 files are a flat sequence of boxes (`ftyp`, `moov`, `mdat`, …); `free` boxes are padding and every player skips straight over their contents, which makes them a tidy hiding spot. This one was ~7.5 KB of non-zero data instead of the zeros it should hold.

## Reading the riddle

Two things are hidden there: a riddle and a 128-character hex blob.

- The hex decodes to an **ELF64 header** — `7f454c46` is `\x7fELF`, flagged 64-bit, little-endian.
- "**Sixty-four runes overwrite**" → an ELF64 header is exactly **64 bytes**, and 128 hex chars = 64 bytes. "films become fangs when the first bytes you bend … the elf beneath wakes" → overwrite the file's first 64 bytes with this header and an ELF emerges.

So the whole MP4 is an executable whose first 64 bytes were swapped out for a valid-looking MP4 start; restore them and it runs.

## Reconstructing the ELF

```python
data = bytearray(open("challenge.mp4","rb").read())
hdr = bytes.fromhex(
  "7f454c4602010100000000000000000002003e0001000000163ed60000000000"
  "de3d960000000000000000000000000000000000400038000100000000000000")
data[:64] = hdr
open("payload.elf","wb").write(data)
```

```
file payload.elf   # ELF 64-bit LSB executable, x86-64, statically linked, no section headers
```

One R+X `PT_LOAD` segment mapped at `0x400000` covers the whole file, and the entry point `0xd63e16` lands in that end-of-file blob. The 9.8 MB of "video" is just inert payload the loader maps alongside the code. A quick syscall audit before running it in the VM shows only `exit` / `write` / `ioctl` / `nanosleep` / `read` — nothing that touches the disk or network, so it's safe to run.

## Reverse engineering

Dropping `payload.elf` into **Ghidra** (import as ELF, base `0x400000`, entry `0xd63e16`) and reading the decompiled `main` (`FUN_00d64168`), alongside `objdump`, gives the shape of the game:

- **RANSOMIT** is a terminal **Sokoban**. The 28×76 map isn't a plain string — it's XOR-decoded from a table at `0xd65176`:

  ```
  cell = (0x0b*i + key*j + 0x37) ^ table[j*0x4c + i]
  ```

- The other encoded blobs (`0xd64f16`…`0xd65096`) are just the "RANSOMIT" banner bitmap and the instruction text (XOR key `0x5a`, step `0x6d`) — not the flag.
- Controls are `wasd`/arrows to move, `u`/`z` undo, `r` reset, `q` quit. The `read` is non-blocking once per frame, so with no keypress the program just loops its title animation (which is why it looks inert at first).
- Crucially, **there is no "you win" / flag routine.** When a crate ends up on a letter tile, the renderer simply draws the *crate's* letter in that cell instead of the tile's own letter. So the flag isn't stored anywhere — it's whatever the tile row *reads* once the crates are arranged.

## Solving the puzzle

Decoding the map gives the board: a row of letter tiles (`B C D` ‖ `F G H I J`) above a row of crates (`A B C D`), with the player below.

```
tiles   B  C  D     F  G  H  I  J
crates  B     C     D        A
player           @
```

The on-screen rules say: **push crates A B C D onto letter tiles so their letters ascend left-to-right.** Crate `A` starts boxed into the right-hand side — the "unwinnable" bait — but a routing does exist. Playing it out by hand, there's exactly one arrangement where the four crates land on tiles with their letters ascending; reading that final tile row (the wall-gap in the middle is the flag's hyphen) spells the flag.

## Flag

```
[redacted]      # format: 3 letters, hyphen, 5 letters
```

## Takeaways

- **Run `strings` first on any unknown file.** It's instant and here it surfaced the entire payload — the riddle *and* the ELF-header hex — before any heavier tooling.
- **`free` / padding boxes in a media container are a classic hiding spot.** Data stashed there survives playback untouched, and because signature scanners like binwalk don't understand box semantics (and the header here was stored as ASCII hex, not raw bytes), structure-awareness or a plain `strings` beats magic-byte carving.
- **A stored header + an "overwrite N bytes" hint = a polyglot.** The same file can satisfy two format parsers at once; restoring the clobbered bytes flips it from one to the other.
- **"Unwinnable" rarely means unsolvable.** Decode the state, understand the win condition from the binary, and the puzzle usually has a path.
