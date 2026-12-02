package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive menu
// ---------------------------------------------------------------------------

func menu(title string, items [][2]string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
			col(pad(it[0], 32), W) + col("─ "+it[1], DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 32), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 32), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func interactive() {
	for {
		c := menu("Main Menu", [][2]string{
			{"Lookup by number", "number → name, signature, note"},
			{"Lookup by name", "name → number (fuzzy fallback)"},
			{"Browse syscall table", "all entries, notable ones flagged"},
			{"Search syscalls", "substring over name + signature"},
			{"Security-notable syscalls", "exploit / malware / escape vectors"},
			{"Show /proc/<pid>/syscall", "what one task is blocked in now"},
			{"System-wide summary", "sample every task, rank syscalls"},
		})
		switch strings.ToLower(c) {
		case "1":
			doLookupNum()
		case "2":
			doLookupName()
		case "3":
			doBrowse()
		case "4":
			doSearch()
		case "5":
			doNotable()
		case "6":
			doPidSyscall()
		case "7":
			doSummary()
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}
