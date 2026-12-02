package main

import (
	"fmt"
	"os"
	"strconv"
)

func runSelfTest() int {
	banner()
	header("Self-Test — table integrity + /proc parsing")
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// Known x86_64 syscall numbers.
	known := map[int]string{0: "read", 1: "write", 2: "open", 59: "execve", 60: "exit",
		257: "openat", 101: "ptrace", 165: "mount", 319: "memfd_create", 321: "bpf"}
	for n, want := range known {
		e, ok := numIdx[n]
		check(fmt.Sprintf("num %d == %s", n, want), ok && e.Name == want)
	}

	// Name index agrees with the number index.
	nameOK := true
	for _, s := range syscalls {
		if nameIdx[s.Name].Num != s.Num {
			nameOK = false
		}
	}
	check("name index consistent with number index", nameOK)

	// Table is sorted by number and has no duplicate numbers.
	sorted, dup := true, false
	seen := map[int]bool{}
	for i, s := range syscalls {
		if i > 0 && syscalls[i-1].Num > s.Num {
			sorted = false
		}
		if seen[s.Num] {
			dup = true
		}
		seen[s.Num] = true
	}
	check("table sorted by number", sorted)
	check("no duplicate syscall numbers", !dup)

	// Notable set is non-empty and execve is flagged.
	nnote := 0
	for _, s := range syscalls {
		if s.notable() {
			nnote++
		}
	}
	check("has security-notable entries", nnote > 0)
	check("execve flagged notable", numIdx[59].notable())

	// /proc/<pid>/syscall parser on our own PID (should not error).
	pid := strconv.Itoa(os.Getpid())
	_, err := readProcSyscall(pid)
	check("read own /proc/<pid>/syscall", err == nil)

	// Search finds a known name.
	check("search 'socket' finds entries", len(searchRows("socket")) > 0)

	fmt.Println()
	rule()
	info(fmt.Sprintf("table entries: %d   notable: %d", len(syscalls), nnote))
	if fail == 0 {
		okMsg(fmt.Sprintf("ALL %d CHECKS PASSED", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
