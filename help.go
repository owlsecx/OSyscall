package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help (TUI)
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
			out = append(out, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	out = append(out, cur)
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func tuiHelp() {
	clear()
	banner()
	rule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	rule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	rule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	usage()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OSyscall is a quick reference for Linux x86_64 system calls and a live view of what the running system is doing. The built-in table maps syscall numbers to names and C signatures, and flags the syscalls that matter for security (execve, ptrace, mount, bpf, memfd_create, init_module and friends) with a one-line note on why.",
	"It also reads /proc/<pid>/syscall to show which syscall a task is currently blocked in, and can sample every task to rank the syscalls the whole system is sitting in — useful for triage and for understanding a strace/seccomp profile.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Lookups and searches work on the offline table and need no privileges. The /proc options read live kernel state; other users' tasks usually require root.",
	"Everything is also available from the command line (see page 2) for scripting.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Lookup by number: enter a syscall number; shows its name, signature, arch and any security note."},
	{"2", "Lookup by name: enter a name; exact match shows full detail, otherwise a fuzzy substring list."},
	{"3", "Browse: the whole table in number order; a ● marks security-notable syscalls."},
	{"4", "Search: substring match over both the name and the C signature."},
	{"5", "Security-notable: just the flagged syscalls and why each one matters in exploit/malware/escape chains."},
	{"6", "Show /proc/<pid>/syscall: the single syscall a task is blocked in right now, with decoded arg registers."},
	{"7", "System-wide summary: sample every readable task and rank which syscalls (or (running)) they are in."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "The table is a curated common subset of x86_64 unistd_64.h, not the full ~400 — it covers the ones you meet in reversing, tracing and triage."},
	{"*", "Numbers are x86_64-specific. Other architectures (arm64, x86-32) renumber syscalls; don't reuse these numbers there."},
	{"*", "/proc/<pid>/syscall of another user's process needs CAP_SYS_PTRACE (usually root). Your own processes are always readable."},
	{"*", "--summary is a cheap, snapshot-based alternative to strace for seeing where the system spends its blocking time."},
}
