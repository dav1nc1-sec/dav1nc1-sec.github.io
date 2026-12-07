---
difficulty: Easy
date: 2026-12-07
summary: A Pug "playground" compiles your input as the template itself, so arbitrary Pug becomes arbitrary server-side JavaScript — straight to RCE and the flag.
tags: [web, ssti, pug, nodejs, rce]
---

# Templates

Templates runs a "super slick" app for playing around with **Pug**, the author's favourite Node templating engine. The brief leans hard on how much you can do with Pug — which is the tell. The app compiles whatever you type into the box as a Pug template, so the intended (and only) chain is a template injection that lands as remote code execution.

## Recon

The room points straight at a single service:

| Port | Service | Notes |
|------|---------|-------|
| 5000 | http    | Node app — **"PUG to HTML Converter"** |

There's no port-scan story to tell and nothing to rule out: the app in front of us *is* the whole attack surface. It's a `Template` textarea pre-filled with a sample Pug document and a **Convert to HTML** button. Submitting the form compiles the textarea as a Pug template server-side and renders the result back as HTML.

That single design choice is the vulnerability. In a healthy app the template is trusted code written by the developer, and the user only supplies **data** that gets dropped into fixed slots. Here that separation is inverted — the user supplies the **template body itself**. For Pug that collapses directly to code execution: a Pug template compiles to a plain Node function with `with(locals)` semantics and no sandbox, so free identifiers like `global` and `process` resolve against the real runtime, and `-` (code), `= expr` (buffered output) and `#{expr}` (interpolation) all evaluate arbitrary JavaScript.

## Foothold — Pug SSTI → RCE

Because the whole input is the template, there's no break-out payload to craft; any Pug we write runs. The only move is to pivot from JavaScript-in-a-template to the Node process APIs. There's no bare `require` in the template scope, but the entry module's `require` is reachable through `global.process.mainModule` — from there we load `child_process` and run commands, stringifying the returned `Buffer` into the output so the result renders on the page.

We go straight for command execution, and let the first command double as both proof and recon. Replace the whole textarea with this and hit **Convert to HTML**:

```
- var r = global.process.mainModule.require
h1= r('child_process').execSync('ls -la').toString()
```

The page renders an `<h1>` containing a full directory listing — which includes **`flag.txt`** sitting in the app's working directory. Code execution is confirmed by the live command output itself.

Then just read it:

```
- var r = global.process.mainModule.require
h1= r('child_process').execSync('cat flag.txt').toString()
```

The rendered `<h1>` holds the flag:

```
flag{redacted}
```

> **Finding #1 — Server-side template injection → RCE.** User input is compiled as a Pug template. Pug permits embedded JavaScript and isn't sandboxed, so controlling the template means controlling server-side code. Fix: never compile untrusted input as a template — pass user data in as *locals* to a fixed, developer-authored template and keep the template source server-side.

## The full path, in one line

Pug "converter" compiles user input as the template → write Pug that reaches `global.process.mainModule.require` → load `child_process` and `execSync` → `ls` finds `flag.txt` in the working dir → `cat flag.txt` = flag.

## Remediation

- **Never render user-supplied input as a template.** Keep template source server-side and pass user values only as data (locals). This is the whole fix; everything else is defence in depth.
- A "try the Pug syntax" feature **can't** be made safe by blocklisting keywords — the engine is designed to run arbitrary JavaScript, so a filter is always one bypass away.
- If live conversion is genuinely required, do it **client-side** (compile in the browser, where nothing reaches the server), or render in a hardened, isolated sandbox / throwaway container with no network access and least privilege — and treat even that as high risk.
