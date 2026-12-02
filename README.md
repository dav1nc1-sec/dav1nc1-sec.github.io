# dav1nc1 · TryHackMe writeups

A GitHub Pages site for TryHackMe writeups, built with Jekyll (GitHub builds it, so you don't
need anything installed locally).

## Adding a writeup

1. Export the writeup as Markdown and save it in `writeups/`, e.g. `writeups/domino.md`.
   Use lowercase names with dashes: the file name becomes the URL (`/writeups/domino.html`).
2. The first `# Heading` becomes the page title. No front matter is needed.
3. Commit and push. GitHub rebuilds the site in a minute or two.

### Optional: card details

Put this block at the very top of a writeup to show a difficulty badge, date, tags and a
one-line summary on the homepage card:

```yaml
---
difficulty: Medium        # Easy / Medium / Hard / Insane (colours the badge)
date: 2026-11-08          # sorts the list, newest first
summary: Chained web bugs from a leaked key to a root cron job.
tags: [web, jwt, rfi, privesc]
---
```

### Screenshots

Put images in `writeups/img/` and reference them relatively:

```markdown
![nmap results](img/domino-nmap.png)
```

## Before publishing a writeup: privacy check

- [ ] No real name, byline or `@mention` (Claude Docs exports add a byline under the title)
- [ ] No email, other usernames, or personal paths (`C:\Users\...`, `/home/<you>`)
- [ ] Screenshots don't show your desktop, browser profile, account name or other tabs
- [ ] Optional: lab IPs swapped for `TARGET` / `ATTACKER_IP`
- [ ] Commits are made as `dav1nc1` (this repo has a local git identity set)

## Publishing on GitHub Pages

1. Create a GitHub repository and push this folder to it.
   Your GitHub username appears in the site URL (`<username>.github.io`), so use an account
   whose name you're happy to show. A repo named `<username>.github.io` serves at the root.
2. On GitHub: **Settings → Pages → Build and deployment → Source: Deploy from a branch**,
   pick `main` and `/ (root)`, then Save.

## Theme

Uses the Overload design system (`assets/css/overload*.css`, copied from `design-system/web`).
Site-specific styles are in `assets/css/site.css`.
