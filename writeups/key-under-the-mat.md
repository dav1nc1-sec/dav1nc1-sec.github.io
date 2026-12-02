---
difficulty: Easy
date: 2026-12-02
summary: Advent of Cyber 2026 Day 2. Why weak passwords fall, played out across three PassSec mini-games covering cracking checklists, OSINT guessing and credential stuffing.
tags: [advent-of-cyber, password-security, osint, credential-stuffing, mfa]
---

# Key Under the Mat

Attackers got into SleighTrack, Wareville's gift-tracking system, through elf accounts and changed the shipment routes for three regions. The passwords were `snowflake123`, `santa` and `wareville1`, and the elves had reused them on their personal accounts too. This Day 2 room explains why those passwords fell and what a strong one looks like. It ends with **PassSec**, a static mini-game site with three missions, one flag each.

There's no target machine. Tasks 1–4 are reading, and Task 5 is the game, opened with **View Site**.

## The theory (Tasks 2–4)

**Weak passwords follow patterns:** common passwords (`123456`), dictionary words, a name or pet plus a year (`sarah1990`, `Fluffy99`) and keyboard walks (`qwerty`, `tyuiop`).

| Attack | How it works | What it exploits |
|---|---|---|
| Brute force | Tries every combination | Short passwords |
| Dictionary | Tries common words and leaked passwords | Words, patterns, common swaps |
| Credential stuffing | Tries leaked email/password pairs on other sites | Password reuse |

**Strong passwords** are long, random and used on only one site. Length matters most. Symbol swaps like `P@ssw0rd!` don't help, because cracking tools try them automatically.

**Password managers** create a different random password for every account, so you only remember one: the master password. **MFA** adds something you *have* or *are* on top of something you *know*, so a phished password alone isn't enough.

## Task 5: PassSec

![PassSec all clear](img/key-under-the-mat-allclear.jpg)

### 01: The Break-In

Elf Robin shows the attacker's checklist, fastest checks first. Trying every combination comes last because it's slow.

![Attacker checklist](img/key-under-the-mat-checklist.jpg)

- `Sunset2019` is caught at step 3, *word + year*.
- `P@ssw0rd!` is caught at step 4, *symbol swaps*.
- Four random, unrelated words get past every shortcut. Only brute force is left, and against a long password that takes basically forever.

Then you sort 20 passwords into survives or cracked. The rule: **long and random survives**. That includes lowercase-only strings like `zprmvqxutbnhskcw` and random word combinations like `acorn feather quartz willow`. Common, dictionary, word + year and swapped passwords are cracked, and so is anything short: `kX9!q` has no pattern, but it's only 5 characters.

![20-password quiz](img/key-under-the-mat-quiz.jpg)

Flag: `THM{redacted}`

### 02: The Stalker's Notebook

This time the attacker targets one person. Elf Maya's public posts are about her dog Coco, her age (which gives her birth year), the Tigers and Bristol. Each post adds guesses to the attacker's notebook, and her "clever" `C0co1994` is already on the list.

![Maya's password in the notebook](img/key-under-the-mat-stalker.jpg)

Then you work out three more passwords from their owners' profiles:

| Profile | Password | Built from |
|---|---|---|
| Elf Jake | `Bessie2015` | car nickname + graduation year |
| Elf Priya | `Milo2019` | cat + wedding year |
| Elf Tom | `Tom2011` | his own name + championship year |

Tom's caught me out: I tried `Champs2011`, `StateChamps2011` and `Champions2011` before seeing that the other half was his name, right at the top of his profile.

Flag: `THM{redacted}`

### 03: The Spare Key

PizzaGo is breached. The leak is just a text file of emails and passwords, and Elf Sam's `Sunshine2015` is in it.

![PizzaGo leak](img/key-under-the-mat-breach.jpg)

As the attacker, you try that pair on Sam's other accounts (credential stuffing). It fails on **NorthBank**, where Sam used a different password. It works on **MailBox**, his email, which is the worst one to lose: from there an attacker can reset the passwords on his other accounts.

![Into the mailbox](img/key-under-the-mat-mailbox.jpg)

Flag: `THM{redacted}`

## Full path

Weak patterns get cracked by the checklist → personal facts get guessed from public posts → one leaked password opens every account that reused it.

## Remediation

- **Length and randomness over complexity:** use a passphrase of 4 or more random words, not a word with swaps or a year added.
- **Keep personal facts out of passwords:** no names, pets, years, teams or towns.
- **Use a different password on every site, kept in a password manager**, so one breach doesn't open your other accounts.
- **Turn on MFA everywhere, starting with email**, because your email can reset everything else.
