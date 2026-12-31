package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// /proc/<pid>/syscall : "running" OR "<nr> <a0>..<a5> <sp> <ip>"
func readProcSyscall(pid string) (string, error) {
	b, err := os.ReadFile(filepath.Join("/proc", pid, "syscall"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func renderPidSyscall(pid, s string) {
	info("PID " + pid)
	info("raw: " + s)
	fmt.Println()
	if s == "running" {
		okMsg("Task is actively running in userspace (not blocked in a syscall)")
		return
	}
	fields := strings.Fields(s)
	if len(fields) < 1 {
		warnMsg("unexpected format")
		return
	}
	nr64, err := strconv.ParseInt(fields[0], 0, 64)
	if err != nil {
		errMsg(err.Error())
		return
	}
	name, args, note := "?", "", ""
	if e, ok := numIdx[int(nr64)]; ok {
		name, args, note = e.Name, e.Args, e.Note
	}
	rows := [][]string{{"nr", fields[0]}, {"name", name}, {"args", args}}
	if note != "" {
		rows = append(rows, []string{"security", note})
	}
	labels := []string{"a0", "a1", "a2", "a3", "a4", "a5", "sp", "ip"}
	for i := 1; i < len(fields) && i-1 < len(labels); i++ {
		rows = append(rows, []string{labels[i-1], fields[i]})
	}
	table([]string{"Field", "Value"}, rows)
}

func doPidSyscall() {
	pid := prompt("PID")
	s, err := readProcSyscall(pid)
	if err != nil {
		errMsg(err.Error())
		if os.Geteuid() != 0 {
			warnMsg("reading /proc/<pid>/syscall of other users usually needs root")
		}
		pause()
		return
	}
	clear()
	banner()
	header("/proc/" + pid + "/syscall")
	renderPidSyscall(pid, s)
	pause()
}

func sampleProc() (total, running, unknown int, counts map[string]int) {
	counts = map[string]int{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		s, err := readProcSyscall(e.Name())
		if err != nil {
			continue
		}
		total++
		if s == "running" {
			running++
			counts["(running)"]++
			continue
		}
		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		nr, err := strconv.ParseInt(fields[0], 0, 64)
		if err != nil {
			continue
		}
		if e2, ok := numIdx[int(nr)]; ok {
			counts[e2.Name]++
		} else {
			unknown++
			counts[fmt.Sprintf("nr=%d", nr)]++
		}
	}
	return
}
