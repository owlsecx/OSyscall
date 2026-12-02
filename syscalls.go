package main

import "sort"

// ---------------------------------------------------------------------------
// Syscall table (Linux x86_64, subset of asm/unistd_64.h).
// Note holds a short security/behaviour note for notable syscalls (empty = none).
// ---------------------------------------------------------------------------

type scEnt struct {
	Num  int
	Name string
	Args string
	Note string // security note; non-empty => flagged "notable"
}

func (s scEnt) notable() bool { return s.Note != "" }

var syscalls = []scEnt{
	{0, "read", "unsigned int fd, char *buf, size_t count", ""},
	{1, "write", "unsigned int fd, const char *buf, size_t count", ""},
	{2, "open", "const char *filename, int flags, umode_t mode", ""},
	{3, "close", "unsigned int fd", ""},
	{4, "stat", "const char *filename, struct stat *statbuf", ""},
	{5, "fstat", "unsigned int fd, struct stat *statbuf", ""},
	{6, "lstat", "const char *filename, struct stat *statbuf", ""},
	{7, "poll", "struct pollfd *ufds, unsigned int nfds, int timeout", ""},
	{8, "lseek", "unsigned int fd, off_t offset, unsigned int whence", ""},
	{9, "mmap", "void *addr, size_t len, int prot, int flags, int fd, off_t off", "RWX mappings enable code injection; watch PROT_EXEC"},
	{10, "mprotect", "unsigned long start, size_t len, unsigned long prot", "flipping a page to PROT_EXEC is a classic shellcode step"},
	{11, "munmap", "unsigned long addr, size_t len", ""},
	{12, "brk", "unsigned long brk", ""},
	{13, "rt_sigaction", "int sig, const struct sigaction *act, ...", ""},
	{14, "rt_sigprocmask", "int how, sigset_t *set, sigset_t *oldset, size_t sigsetsize", ""},
	{16, "ioctl", "unsigned int fd, unsigned int cmd, unsigned long arg", ""},
	{17, "pread64", "unsigned int fd, char *buf, size_t count, loff_t pos", ""},
	{18, "pwrite64", "unsigned int fd, const char *buf, size_t count, loff_t pos", ""},
	{19, "readv", "unsigned long fd, const struct iovec *vec, unsigned long vlen", ""},
	{20, "writev", "unsigned long fd, const struct iovec *vec, unsigned long vlen", ""},
	{21, "access", "const char *filename, int mode", ""},
	{22, "pipe", "int *fildes", ""},
	{23, "select", "int n, fd_set *inp, fd_set *outp, fd_set *exp, struct timeval *tvp", ""},
	{24, "sched_yield", "", ""},
	{25, "mremap", "unsigned long addr, unsigned long old_len, unsigned long new_len, ...", ""},
	{28, "madvise", "unsigned long start, size_t len, int behavior", ""},
	{32, "dup", "unsigned int fildes", ""},
	{33, "dup2", "unsigned int oldfd, unsigned int newfd", ""},
	{35, "nanosleep", "struct timespec *req, struct timespec *rem", ""},
	{39, "getpid", "", ""},
	{41, "socket", "int family, int type, int protocol", "network egress / C2 channels start here"},
	{42, "connect", "int fd, struct sockaddr *uservaddr, int addrlen", "outbound connections; reverse-shell indicator"},
	{43, "accept", "int fd, struct sockaddr *upeer_sockaddr, int *upeer_addrlen", ""},
	{44, "sendto", "int fd, void *buff, size_t len, unsigned int flags, ...", ""},
	{45, "recvfrom", "int fd, void *ubuf, size_t size, unsigned int flags, ...", ""},
	{46, "sendmsg", "int fd, struct user_msghdr *msg, unsigned int flags", ""},
	{47, "recvmsg", "int fd, struct user_msghdr *msg, unsigned int flags", ""},
	{48, "shutdown", "int fd, int how", ""},
	{49, "bind", "int fd, struct sockaddr *umyaddr, int addrlen", "bind shells / listeners"},
	{50, "listen", "int fd, int backlog", ""},
	{51, "getsockname", "int fd, struct sockaddr *usockaddr, int *usockaddr_len", ""},
	{52, "getpeername", "int fd, struct sockaddr *usockaddr, int *usockaddr_len", ""},
	{53, "socketpair", "int family, int type, int protocol, int *usockvec", ""},
	{54, "setsockopt", "int fd, int level, int optname, char *optval, int optlen", ""},
	{55, "getsockopt", "int fd, int level, int optname, char *optval, int *optlen", ""},
	{56, "clone", "unsigned long clone_flags, unsigned long newsp, ...", "namespace flags (CLONE_NEWUSER etc.) → container/sandbox escapes"},
	{57, "fork", "", ""},
	{58, "vfork", "", ""},
	{59, "execve", "const char *filename, const char *const argv[], const char *const envp[]", "process execution — primary malware/exploit indicator"},
	{60, "exit", "int error_code", ""},
	{61, "wait4", "pid_t upid, int *stat_addr, int options, struct rusage *ru", ""},
	{62, "kill", "pid_t pid, int sig", ""},
	{63, "uname", "struct old_utsname *name", ""},
	{72, "fcntl", "unsigned int fd, unsigned int cmd, unsigned long arg", ""},
	{74, "fsync", "unsigned int fd", ""},
	{76, "truncate", "const char *path, long length", ""},
	{77, "ftruncate", "unsigned int fd, unsigned long length", ""},
	{78, "getdents", "unsigned int fd, struct linux_dirent *dirent, unsigned int count", ""},
	{79, "getcwd", "char *buf, unsigned long size", ""},
	{80, "chdir", "const char *filename", ""},
	{81, "fchdir", "unsigned int fd", ""},
	{82, "rename", "const char *oldname, const char *newname", ""},
	{83, "mkdir", "const char *pathname, umode_t mode", ""},
	{84, "rmdir", "const char *pathname", ""},
	{85, "creat", "const char *pathname, umode_t mode", ""},
	{86, "link", "const char *oldname, const char *newname", ""},
	{87, "unlink", "const char *pathname", ""},
	{88, "symlink", "const char *oldname, const char *newname", ""},
	{89, "readlink", "const char *path, char *buf, int bufsiz", ""},
	{90, "chmod", "const char *filename, umode_t mode", "setuid/setgid bits are a privilege-escalation vector"},
	{91, "fchmod", "unsigned int fd, umode_t mode", ""},
	{92, "chown", "const char *filename, uid_t user, gid_t group", ""},
	{95, "umask", "int mask", ""},
	{96, "gettimeofday", "struct timeval *tv, struct timezone *tz", ""},
	{97, "getrlimit", "unsigned int resource, struct rlimit *rlim", ""},
	{101, "ptrace", "long request, long pid, void *addr, void *data", "process inspection/injection; used by debuggers AND malware"},
	{102, "getuid", "", ""},
	{104, "getgid", "", ""},
	{105, "setuid", "uid_t uid", "privilege change; drop-or-gain root"},
	{106, "setgid", "gid_t gid", ""},
	{107, "geteuid", "", ""},
	{108, "getegid", "", ""},
	{110, "getppid", "", ""},
	{111, "getpgrp", "", ""},
	{126, "capset", "cap_user_header_t header, const cap_user_data_t data", "sets process capabilities; privilege manipulation"},
	{135, "personality", "unsigned int personality", "can disable ASLR (ADDR_NO_RANDOMIZE) to ease exploitation"},
	{137, "statfs", "const char *pathname, struct statfs *buf", ""},
	{155, "pivot_root", "const char *new_root, const char *put_old", "container root switch; sandbox/escape relevant"},
	{157, "prctl", "int option, unsigned long arg2, ...", "PR_SET_DUMPABLE / seccomp / no_new_privs toggles"},
	{158, "arch_prctl", "int code, unsigned long addr", ""},
	{165, "mount", "char *dev, char *dir, char *type, unsigned long flags, void *data", "filesystem mounts; container escape / overlay tricks"},
	{166, "umount2", "const char *target, int flags", ""},
	{169, "reboot", "int magic1, int magic2, unsigned int cmd, void *arg", "can halt/reboot the host"},
	{175, "init_module", "void *umod, unsigned long len, const char *uargs", "loads a kernel module — rootkit/LKM vector"},
	{176, "delete_module", "const char *name_user, unsigned int flags", "unloads a kernel module"},
	{186, "gettid", "", ""},
	{200, "tkill", "pid_t pid, int sig", ""},
	{201, "time", "time_t *tloc", ""},
	{202, "futex", "u32 *uaddr, int op, u32 val, ...", ""},
	{217, "getdents64", "unsigned int fd, struct linux_dirent64 *dirent, unsigned int count", ""},
	{218, "set_tid_address", "int *tidptr", ""},
	{228, "clock_gettime", "clockid_t which_clock, struct timespec *tp", ""},
	{230, "clock_nanosleep", "clockid_t which_clock, int flags, ...", ""},
	{231, "exit_group", "int error_code", ""},
	{232, "epoll_wait", "int epfd, struct epoll_event *events, int maxevents, int timeout", ""},
	{233, "epoll_ctl", "int epfd, int op, int fd, struct epoll_event *event", ""},
	{234, "tgkill", "pid_t tgid, pid_t pid, int sig", ""},
	{246, "kexec_load", "unsigned long entry, unsigned long nr_segments, ...", "loads a new kernel for kexec — host takeover vector"},
	{247, "waitid", "int which, pid_t upid, struct siginfo *infop, int options, ...", ""},
	{248, "add_key", "const char *type, const char *desc, const void *payload, ...", "kernel keyring; credential storage"},
	{250, "keyctl", "int cmd, unsigned long arg2, ...", "kernel keyring control"},
	{257, "openat", "int dfd, const char *filename, int flags, umode_t mode", ""},
	{262, "newfstatat", "int dfd, const char *filename, struct stat *statbuf, int flag", ""},
	{263, "unlinkat", "int dfd, const char *pathname, int flag", ""},
	{266, "symlinkat", "const char *oldname, int newdfd, const char *newname", ""},
	{267, "readlinkat", "int dfd, const char *pathname, char *buf, int bufsiz", ""},
	{269, "fchmodat", "int dfd, const char *filename, umode_t mode", ""},
	{270, "faccessat", "int dfd, const char *filename, int mode", ""},
	{272, "unshare", "unsigned long unshare_flags", "creates new namespaces; container/sandbox relevant"},
	{273, "set_robust_list", "struct robust_list_head *head, size_t len", ""},
	{280, "utimensat", "int dfd, const char *filename, struct timespec *utimes, int flags", "timestomping — anti-forensics indicator"},
	{288, "accept4", "int fd, struct sockaddr *upeer_sockaddr, int *upeer_addrlen, int flags", ""},
	{291, "epoll_create1", "int flags", ""},
	{292, "dup3", "unsigned int oldfd, unsigned int newfd, int flags", ""},
	{293, "pipe2", "int *fildes, int flags", ""},
	{302, "prlimit64", "pid_t pid, unsigned int resource, ...", ""},
	{308, "setns", "int fd, int nstype", "joins another process' namespace — container escape"},
	{310, "process_vm_readv", "pid_t pid, const struct iovec *lvec, ...", "reads another process' memory — credential theft"},
	{311, "process_vm_writev", "pid_t pid, const struct iovec *lvec, ...", "writes another process' memory — injection"},
	{313, "finit_module", "int fd, const char *uargs, int flags", "loads a kernel module from an fd — rootkit vector"},
	{317, "seccomp", "unsigned int op, unsigned int flags, void *uargs", "installs syscall filters; sandboxing primitive"},
	{318, "getrandom", "char *buf, size_t count, unsigned int flags", ""},
	{319, "memfd_create", "const char *name, unsigned int flags", "anonymous in-memory file — fileless execution vector"},
	{321, "bpf", "int cmd, union bpf_attr *attr, unsigned int size", "eBPF programs; powerful and abuse-prone"},
	{322, "execveat", "int dfd, const char *filename, const char *const argv[], ...", "exec via fd — pairs with memfd for fileless exec"},
	{332, "statx", "int dfd, const char *filename, unsigned flags, unsigned mask, struct statx *buffer", ""},
	{334, "rseq", "struct rseq *rseq, uint32_t rseq_len, int flags, uint32_t sig", ""},
	{435, "clone3", "struct clone_args *uargs, size_t size", "modern clone; namespace flags → sandbox escapes"},
	{436, "close_range", "unsigned int first, unsigned int last, unsigned int flags", ""},
	{439, "faccessat2", "int dfd, const char *filename, int mode, int flags", ""},
	{441, "epoll_pwait2", "int epfd, struct epoll_event *events, int maxevents, ...", ""},
	{425, "io_uring_setup", "u32 entries, struct io_uring_params *p", "async I/O ring; can bypass some syscall-based monitoring"},
	{426, "io_uring_enter", "unsigned int fd, u32 to_submit, ...", ""},
	{427, "io_uring_register", "unsigned int fd, unsigned int op, ...", ""},
}

var (
	numIdx  map[int]scEnt
	nameIdx map[string]scEnt
)

func init() {
	sort.Slice(syscalls, func(i, j int) bool { return syscalls[i].Num < syscalls[j].Num })
	numIdx = map[int]scEnt{}
	nameIdx = map[string]scEnt{}
	for _, s := range syscalls {
		numIdx[s.Num] = s
		nameIdx[s.Name] = s
	}
}

func trunc(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
