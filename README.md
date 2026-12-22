<h1 align="center">🦉 OSyscall</h1>

<p align="center"><b>Linux Syscall Reference &amp; /proc Activity Summary</b><br/>
lookup by number / name · search · notable · per-PID · system sample</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSyscall/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only systems and process activity you are authorised to analyse. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OSyscall is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Two tools in one. First, a syscall **reference**: look up a Linux x86-64 syscall by number or name, search names and signatures, print the whole table, or just the security-notable ones (the `ptrace`, `execve`, `mount`, `keyctl` sort of thing). Second, a live **`/proc` view**: show what a PID is currently blocked in (`/proc/PID/syscall`), or sample every task on the box and rank which syscalls processes are sitting in right now — a quick, dependency-free way to see what the system is doing.

---

## 💭 Why I built this

I was tired of grepping man pages and /proc mid-incident. I wanted a single offline syscall reference that also summarises process activity from /proc without extra packages. That is OSyscall.

— Khaled.s.Haddad

---

## ✨ Features

- **Linux syscall reference** keyed by number and name
- **/proc activity summary** without extra packages
- Search, notable syscalls and sorted tables
- Interactive menu and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OSyscall` from the
[v1.0 release](https://github.com/owlsecx/OSyscall/releases/tag/v1.0):

```bash
chmod +x OSyscall
./OSyscall
```

**From source:**

```bash
git clone https://github.com/owlsecx/OSyscall.git
cd OSyscall
go build -o OSyscall .
./OSyscall
# or install it into your Go bin directory:
go install github.com/owlsecx/OSyscall@latest
```

---

## 🚀 Usage

```bash
OSyscall --num 59          # 59 -> execve
OSyscall --name execve
OSyscall --search socket   # names + signatures
OSyscall --list            # the whole table
OSyscall --notable         # the security-interesting ones
```

Run `OSyscall` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and the demo
ui.go        colours, banner, prompts and tables
syscalls.go  the syscall table, the number index and notable flags
lookup.go    lookup / search / browse / notable / summary views
proc.go      /proc/PID/syscall reading and the system-wide sample
tui.go       interactive menu
help.go      in-app help pages
selftest.go  table-integrity self-tests
```

---

## 🔍 Transparency

OSyscall is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSyscall/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
