package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Rendering helpers shared by TUI + CLI
// ---------------------------------------------------------------------------

func showEntry(s scEnt) {
	rows := [][]string{
		{"number", strconv.Itoa(s.Num)},
		{"name", s.Name},
		{"args", s.Args},
		{"arch", "x86_64 Linux"},
	}
	if s.notable() {
		rows = append(rows, []string{"security", s.Note})
	}
	table([]string{"Field", "Value"}, rows)
	if s.notable() {
		fmt.Println()
		warnMsg("security-notable syscall")
	}
}

func searchRows(q string) [][]string {
	q = strings.ToLower(q)
	rows := [][]string{}
	for _, s := range syscalls {
		if strings.Contains(s.Name, q) || strings.Contains(strings.ToLower(s.Args), q) {
			flag := ""
			if s.notable() {
				flag = col("●", OR)
			}
			rows = append(rows, []string{strconv.Itoa(s.Num), s.Name, trunc(s.Args, 42), flag})
		}
	}
	return rows
}

// ---------------------------------------------------------------------------
// Interactive handlers
// ---------------------------------------------------------------------------

func doLookupNum() {
	v := prompt("syscall number")
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		errMsg("not a number")
		pause()
		return
	}
	clear()
	banner()
	header("Syscall by number")
	if s, ok := numIdx[n]; ok {
		showEntry(s)
	} else {
		errMsg(fmt.Sprintf("no x86_64 syscall has the number %d (table of Linux 6.12, %d entries)", n, len(syscalls)))
	}
	pause()
}

func doLookupName() {
	name := strings.ToLower(strings.TrimSpace(prompt("syscall name")))
	clear()
	banner()
	header("Syscall by name")
	if s, ok := nameIdx[name]; ok {
		showEntry(s)
	} else {
		rows := searchRows(name)
		if len(rows) == 0 {
			errMsg("not found")
		} else {
			info("Partial matches:")
			table([]string{"Num", "Name", "Args", "⚑"}, rows)
		}
	}
	pause()
}

func doBrowse() {
	clear()
	banner()
	header("Syscall table (x86_64)")
	info(fmt.Sprintf("%d syscalls in table   (● = security-notable)", len(syscalls)))
	rows := [][]string{}
	for _, s := range syscalls {
		flag := ""
		if s.notable() {
			flag = col("●", OR)
		}
		rows = append(rows, []string{strconv.Itoa(s.Num), s.Name, trunc(s.Args, 48), flag})
	}
	table([]string{"Num", "Name", "Args", "⚑"}, rows)
	pause()
}

func doSearch() {
	q := strings.ToLower(prompt("search substring"))
	clear()
	banner()
	header("Search: " + q)
	rows := searchRows(q)
	if len(rows) == 0 {
		warnMsg("no matches")
	} else {
		table([]string{"Num", "Name", "Args", "⚑"}, rows)
		info(fmt.Sprintf("%d match(es)", len(rows)))
	}
	pause()
}

func doNotable() {
	clear()
	banner()
	header("Security-notable syscalls")
	rows := [][]string{}
	for _, s := range syscalls {
		if s.notable() {
			rows = append(rows, []string{strconv.Itoa(s.Num), s.Name, trunc(s.Note, 52)})
		}
	}
	table([]string{"Num", "Name", "Why it matters"}, rows)
	info(fmt.Sprintf("%d flagged syscalls — common in exploit, malware or escape chains", len(rows)))
	pause()
}

type scCount struct {
	k string
	v int
}

func doSummary() {
	clear()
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
	if total == 0 {
		warnMsg("no readable tasks (need /proc; other users' tasks usually need root)")
		pause()
		return
	}
	fmt.Println()
	rows := [][]string{}
	for i, x := range ks {
		if i >= 25 {
			break
		}
		rows = append(rows, []string{x.k, strconv.Itoa(x.v)})
	}
	table([]string{"Syscall / State", "Count"}, rows)
	pause()
}
