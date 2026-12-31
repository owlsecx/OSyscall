// ============================================================
//
//	OSyscall — Linux x86_64 Syscall Reference · /proc Activity
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only, CGO disabled, static build) — OWL suite
//
//	A curated x86_64 syscall table (numbers, names, signatures and
//	security notes) plus a live view of what the running system is
//	doing: read /proc/<pid>/syscall for one task, or sample every
//	task and summarise which syscalls processes are blocked in.
//
// ============================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("MODES")
	fmt.Println("    --num N            look up syscall by number")
	fmt.Println("    --name NAME        look up syscall by name")
	fmt.Println("    --search STR       substring search over name + signature")
	fmt.Println("    --list             print the whole table")
	fmt.Println("    --notable          print only the security-notable syscalls")
	fmt.Println("    --pid PID          show /proc/PID/syscall (what it is blocked in)")
	fmt.Println("    --summary          sample every /proc task and rank syscalls")
	fmt.Println()
	sec("OUTPUT")
	fmt.Println("    --no-color         disable ANSI colour")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --num 59")
	fmt.Println("    " + APPNAME + " --name execve")
	fmt.Println("    " + APPNAME + " --search socket")
	fmt.Println("    " + APPNAME + " --notable")
	fmt.Println("    " + APPNAME + " --pid 1")
	fmt.Println("    " + APPNAME + " --summary")
	fmt.Println()
	rule()
}

// ---------------------------------------------------------------------------
// Demo + self-test
// ---------------------------------------------------------------------------

func runDemo() {
	banner()
	header("Demo — notable syscalls + live self view")
	rows := [][]string{}
	for _, n := range []int{59, 101, 165, 319, 175} {
		if s, ok := numIdx[n]; ok {
			rows = append(rows, []string{strconv.Itoa(s.Num), s.Name, trunc(s.Note, 46)})
		}
	}
	table([]string{"Num", "Name", "Why it matters"}, rows)
	fmt.Println()
	pid := strconv.Itoa(os.Getpid())
	if s, err := readProcSyscall(pid); err == nil {
		info("This process (/proc/" + pid + "/syscall):")
		fmt.Println()
		renderPidSyscall(pid, s)
	}
}

// ---------------------------------------------------------------------------

func printList(onlyNotable bool) {
	banner()
	if onlyNotable {
		header("Security-notable syscalls")
	} else {
		header("Syscall table (x86_64)")
	}
	rows := [][]string{}
	for _, s := range syscalls {
		if onlyNotable && !s.notable() {
			continue
		}
		flag := ""
		if s.notable() {
			flag = "●"
		}
		rows = append(rows, []string{strconv.Itoa(s.Num), s.Name, trunc(s.Args, 46), flag})
	}
	table([]string{"Num", "Name", "Args", "⚑"}, rows)
}

func main() {
	var (
		fNum     = flag.Int("num", -1, "")
		fName    = flag.String("name", "", "")
		fSearch  = flag.String("search", "", "")
		fList    = flag.Bool("list", false, "")
		fNotable = flag.Bool("notable", false, "")
		fPid     = flag.String("pid", "", "")
		fSummary = flag.Bool("summary", false, "")
		fNoCol   = flag.Bool("no-color", false, "")
		fDemo    = flag.Bool("demo", false, "")
		fSelf    = flag.Bool("selftest", false, "")
		fVerN    = flag.Bool("version", false, "")
	)
	flag.Usage = usage
	flag.Parse()
	if *fNoCol {
		noColor = true
	}
	switch {
	case *fVerN:
		fmt.Printf("%s %s  (OWL suite — %s / %s)\n", APPNAME, VERSION, AUTHOR, WEBSITE)
		return
	case *fSelf:
		os.Exit(runSelfTest())
	case *fDemo:
		runDemo()
		return
	case *fNum >= 0:
		banner()
		header("Syscall by number")
		if s, ok := numIdx[*fNum]; ok {
			showEntry(s)
		} else {
			errMsg(fmt.Sprintf("no x86_64 syscall has the number %d (table of Linux 6.12)", *fNum))
			os.Exit(1)
		}
	case *fName != "":
		banner()
		header("Syscall by name")
		if s, ok := nameIdx[strings.ToLower(*fName)]; ok {
			showEntry(s)
		} else {
			rows := searchRows(strings.ToLower(*fName))
			if len(rows) == 0 {
				errMsg("not found")
				os.Exit(1)
			}
			table([]string{"Num", "Name", "Args", "⚑"}, rows)
		}
	case *fSearch != "":
		banner()
		header("Search: " + *fSearch)
		rows := searchRows(*fSearch)
		if len(rows) == 0 {
			warnMsg("no matches")
			os.Exit(1)
		}
		table([]string{"Num", "Name", "Args", "⚑"}, rows)
	case *fNotable:
		printList(true)
	case *fList:
		printList(false)
	case *fPid != "":
		s, err := readProcSyscall(*fPid)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		banner()
		header("/proc/" + *fPid + "/syscall")
		renderPidSyscall(*fPid, s)
	case *fSummary:
		doSummaryCLI()
	default:
		interactive()
	}
}

func doSummaryCLI() {
	banner()
	header("System-wide /proc syscall summary")
	total, running, unknown, counts := sampleProc()
	var ks []scCount
	for k, v := range counts {
		ks = append(ks, scCount{k, v})
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].v != ks[j].v {
			return ks[i].v > ks[j].v
		}
		return ks[i].k < ks[j].k
	})
	info(fmt.Sprintf("Processes sampled: %d   running(userspace): %d   unknown-nr: %d", total, running, unknown))
	rows := [][]string{}
	for i, x := range ks {
		if i >= 25 {
			break
		}
		rows = append(rows, []string{x.k, strconv.Itoa(x.v)})
	}
	table([]string{"Syscall / State", "Count"}, rows)
}
