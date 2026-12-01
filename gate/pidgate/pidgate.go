// Package pidgate restricts a gocryptfs FUSE mount to registered processes and
// their descendants. It is copied into the gocryptfs source tree by
// gate/build.sh and wired in by gate/gocryptfs-v2.7.0.patch.
//
// Membership rule (decided in the design discussion, option B):
//   - A root is an explicit grant: (pid, starttime) of a live process.
//   - A caller is admitted when walking its PPid chain reaches a live root.
//     Every process seen on that chain is remembered as a member of that root,
//     so it keeps access after being reparented (setsid, nohup, parent exit).
//   - Identities are (tgid, starttime); a reused PID never inherits a grant.
//   - Revoking a root, or the root exiting, drops the root and its members.
//   - Optionally, every process inside a fixed cgroup v2 subtree (for example
//     the systemd unit running DSH) is admitted, so a restarted service keeps
//     access without a new password.
package pidgate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxDepth bounds the ancestry walk.
const maxDepth = 1024

type member struct {
	start uint64
	root  int
}

// Gate holds the registry. The zero value is unusable; use New.
type Gate struct {
	mu      sync.Mutex
	roots   map[int]uint64 // pid -> starttime
	members map[int]member // tgid -> remembered membership
	verify  func(password []byte) bool
	pwMu    sync.Mutex // serialises password checks (scrypt is expensive)
	cgroups []string   // admitted cgroup v2 subtrees, fixed at mount time
}

// AllowCgroups admits every process inside these cgroup v2 paths
// (as printed after "0::" in /proc/<pid>/cgroup). Call before serving.
func (g *Gate) AllowCgroups(paths []string) {
	g.cgroups = append(g.cgroups, paths...)
}

func cgroupOf(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "0::"); ok {
			return v, nil
		}
	}
	return "", errors.New("no cgroup v2 entry")
}

func (g *Gate) inCgroup(pid int) bool {
	if len(g.cgroups) == 0 {
		return false
	}
	cg, err := cgroupOf(pid)
	if err != nil {
		return false
	}
	for _, c := range g.cgroups {
		if cg == c || strings.HasPrefix(cg, c+"/") {
			return true
		}
	}
	return false
}

// New returns a gate that verifies grant passwords with verify.
func New(verify func(password []byte) bool) *Gate {
	g := &Gate{roots: map[int]uint64{}, members: map[int]member{}, verify: verify}
	go g.pruneLoop()
	return g
}

// procStat returns ppid and starttime (clock ticks since boot) of pid.
func procStat(pid int) (ppid int, start uint64, err error) {
	if pid <= 0 {
		return 0, 0, syscall.ESRCH
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, err
	}
	// comm may contain spaces and ')', so split after the last ')'.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, 0, errors.New("malformed stat")
	}
	f := strings.Fields(string(b[i+1:]))
	// f[0]=state(3) f[1]=ppid(4) ... f[19]=starttime(22)
	if len(f) < 20 {
		return 0, 0, errors.New("short stat")
	}
	if f[0] == "Z" || f[0] == "X" {
		return 0, 0, syscall.ESRCH
	}
	if ppid, err = strconv.Atoi(f[1]); err != nil {
		return 0, 0, err
	}
	start, err = strconv.ParseUint(f[19], 10, 64)
	return ppid, start, err
}

// tgidOf maps a thread id (what FUSE reports) to its thread group id.
func tgidOf(tid int) (int, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("no Tgid")
}

// StartTime returns the starttime of a live process.
func StartTime(pid int) (uint64, error) {
	_, s, err := procStat(pid)
	return s, err
}

// Allow registers pid as a root. If start is non-zero it must match.
func (g *Gate) Allow(pid int, start uint64) error {
	s, err := StartTime(pid)
	if err != nil {
		return fmt.Errorf("process %d not found", pid)
	}
	if start != 0 && s != start {
		return fmt.Errorf("process %d changed identity", pid)
	}
	g.mu.Lock()
	g.roots[pid] = s
	g.mu.Unlock()
	return nil
}

// Revoke removes a root and every member admitted through it.
func (g *Gate) Revoke(pid int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.roots[pid]
	g.dropLocked(pid)
	return ok
}

func (g *Gate) dropLocked(root int) {
	delete(g.roots, root)
	for k, m := range g.members {
		if m.root == root {
			delete(g.members, k)
		}
	}
}

func (g *Gate) rootLiveLocked(pid int) bool {
	_, ok := g.roots[pid]
	return ok
}

// Admit reports whether the FUSE caller tid may touch plaintext.
func (g *Gate) Admit(tid uint32) bool {
	if tid == 0 || tid > 1<<30 {
		// 0: kernel-internal or caller outside our PID namespace.
		return false
	}
	tgid, err := tgidOf(int(tid))
	if err != nil {
		return false
	}
	if g.inCgroup(tgid) {
		return true
	}
	ppid, start, err := procStat(tgid)
	if err != nil {
		return false
	}
	g.mu.Lock()
	if m, ok := g.members[tgid]; ok && m.start == start && g.rootLiveLocked(m.root) {
		g.mu.Unlock()
		return true
	}
	g.mu.Unlock()

	type hop struct {
		pid   int
		start uint64
	}
	var chain []hop
	pid, pstart, parent := tgid, start, ppid
	for depth := 0; depth < maxDepth; depth++ {
		g.mu.Lock()
		if rs, ok := g.roots[pid]; ok && rs == pstart {
			for _, h := range chain {
				g.members[h.pid] = member{start: h.start, root: pid}
			}
			g.mu.Unlock()
			return true
		}
		if m, ok := g.members[pid]; ok && m.start == pstart && g.rootLiveLocked(m.root) {
			for _, h := range chain {
				g.members[h.pid] = member{start: h.start, root: m.root}
			}
			g.mu.Unlock()
			return true
		}
		g.mu.Unlock()
		if parent <= 1 {
			return false
		}
		chain = append(chain, hop{pid, pstart})
		nppid, nstart, err := procStat(parent)
		// A parent cannot be younger than its child; otherwise the PID was reused.
		if err != nil || nstart > pstart {
			return false
		}
		pid, pstart, parent = parent, nstart, nppid
	}
	return false
}

// Grant is one registered root.
type Grant struct {
	Pid   int    `json:"pid"`
	Start uint64 `json:"start"`
}

// Grants lists live roots.
func (g *Gate) Grants() []Grant {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Grant, 0, len(g.roots))
	for p, s := range g.roots {
		out = append(out, Grant{p, s})
	}
	return out
}

func (g *Gate) prune() {
	g.mu.Lock()
	roots := make(map[int]uint64, len(g.roots))
	for p, s := range g.roots {
		roots[p] = s
	}
	members := make(map[int]member, len(g.members))
	for p, m := range g.members {
		members[p] = m
	}
	g.mu.Unlock()
	var deadRoots, deadMembers []int
	for p, s := range roots {
		if cur, err := StartTime(p); err != nil || cur != s {
			deadRoots = append(deadRoots, p)
		}
	}
	for p, m := range members {
		if cur, err := StartTime(p); err != nil || cur != m.start {
			deadMembers = append(deadMembers, p)
		}
	}
	g.mu.Lock()
	for _, p := range deadRoots {
		if g.roots[p] == roots[p] {
			g.dropLocked(p)
		}
	}
	for _, p := range deadMembers {
		if g.members[p] == members[p] {
			delete(g.members, p)
		}
	}
	g.mu.Unlock()
}

func (g *Gate) pruneLoop() {
	for range time.Tick(5 * time.Second) {
		g.prune()
	}
}

// ---------------------------------------------------------------- control socket

type request struct {
	Op       string `json:"op"`
	Pid      int    `json:"pid"`
	Start    uint64 `json:"start"`
	Password string `json:"password"`
}

type response struct {
	Ok      bool    `json:"ok"`
	Error   string  `json:"error,omitempty"`
	Allowed *bool   `json:"allowed,omitempty"`
	Grants  []Grant  `json:"grants,omitempty"`
	Cgroups []string `json:"cgroups,omitempty"`
}

// Listen creates the control socket (mode 0600) at path. A stale socket left
// by a crashed instance is replaced; any other existing file is an error.
func Listen(path string) (*net.UnixListener, error) {
	if st, err := os.Lstat(path); err == nil {
		sys, _ := st.Sys().(*syscall.Stat_t)
		if st.Mode()&os.ModeSocket == 0 || sys == nil || int(sys.Uid) != os.Getuid() {
			return nil, fmt.Errorf("%s exists and is not our socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use", path)
		}
		os.Remove(path)
	}
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	return l, nil
}

// Serve answers control requests until l is closed.
func (g *Gate) Serve(l *net.UnixListener) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go g.handle(c)
	}
}

func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *syscall.Ucred
	var cerr error
	err = raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err == nil {
		err = cerr
	}
	if err != nil {
		return -1, err
	}
	return int(cred.Uid), nil
}

func (g *Gate) handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	reply := func(r response) {
		b, _ := json.Marshal(r)
		c.Write(append(b, '\n'))
	}
	if uid, err := peerUID(c); err != nil || uid != os.Getuid() {
		reply(response{Error: "FORBIDDEN"})
		return
	}
	line, err := bufio.NewReaderSize(c, 4096).ReadSlice('\n')
	if err != nil {
		reply(response{Error: "INVALID_REQUEST"})
		return
	}
	defer clear(line)
	var req request
	if json.Unmarshal(line, &req) != nil {
		reply(response{Error: "INVALID_REQUEST"})
		return
	}
	switch req.Op {
	case "allow":
		pw := []byte(req.Password)
		req.Password = ""
		ok := g.checkPassword(pw)
		clear(pw)
		if !ok {
			reply(response{Error: "INVALID_PASSWORD"})
			return
		}
		if err := g.Allow(req.Pid, req.Start); err != nil {
			reply(response{Error: "NO_SUCH_PROCESS"})
			return
		}
		reply(response{Ok: true})
	case "revoke":
		reply(response{Ok: g.Revoke(req.Pid)})
	case "check":
		allowed := false
		if req.Pid > 0 {
			allowed = g.Admit(uint32(req.Pid))
		}
		reply(response{Ok: true, Allowed: &allowed})
	case "list":
		reply(response{Ok: true, Grants: g.Grants(), Cgroups: g.cgroups})
	default:
		reply(response{Error: "INVALID_REQUEST"})
	}
}

func (g *Gate) checkPassword(pw []byte) bool {
	g.pwMu.Lock()
	defer g.pwMu.Unlock()
	if len(pw) == 0 || len(pw) > 128 || g.verify == nil || !g.verify(pw) {
		time.Sleep(time.Second)
		return false
	}
	return true
}

// ParseCgroups parses a comma separated list of absolute cgroup v2 paths.
func ParseCgroups(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.HasPrefix(f, "/") || f == "/" || strings.Contains(f, "/../") ||
			strings.HasSuffix(f, "/..") || strings.HasSuffix(f, "/") {
			return nil, fmt.Errorf("invalid cgroup %q", f)
		}
		out = append(out, f)
	}
	return out, nil
}

// ParsePids parses a comma separated list of PIDs.
func ParsePids(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		p, err := strconv.Atoi(f)
		if err != nil || p <= 1 {
			return nil, fmt.Errorf("invalid pid %q", f)
		}
		out = append(out, p)
	}
	return out, nil
}
