package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
)

type captureGroup struct {
	name  string
	hooks []string
}

// An incompatible unused variant must not break startup.
func writeHook(format []byte) string {
	if bytes.Contains(format, []byte("field:__data_loc")) {
		return "raw_syscalls/sys_enter"
	}
	return "syscalls/sys_enter_write"
}

// The first group owns all maps and is mandatory.
func captureGroups(write string) []captureGroup {
	groups := []captureGroup{{"main", []string{
		"sched/sched_process_fork", "sched/sched_process_exit",
		"syscalls/sys_enter_connect", "syscalls/sys_enter_close",
		"syscalls/sys_enter_accept", "syscalls/sys_exit_accept",
		"syscalls/sys_enter_accept4", "syscalls/sys_exit_accept4",
		write, "syscalls/sys_exit_write",
		"syscalls/sys_enter_read", "syscalls/sys_exit_read",
	}}}
	for _, pair := range [][2]string{{"readv", "writev"}, {"sendmsg", "recvmsg"}, {"sendto", "recvfrom"}} {
		g := captureGroup{name: strings.Join(pair[:], "/")}
		for _, call := range pair {
			g.hooks = append(g.hooks, "syscalls/sys_enter_"+call, "syscalls/sys_exit_"+call)
		}
		groups = append(groups, g)
	}
	return groups
}

// accept and accept4 use the same address argument and returned FD.
// The eight I/O exits read only ctx->ret after entry normalized the args.
// Each tracepoint still gets its own link owned by its original group.
func sharedHook(hook string) string {
	switch hook {
	case "syscalls/sys_enter_accept", "syscalls/sys_exit_accept":
		return hook + "4"
	case "syscalls/sys_exit_writev", "syscalls/sys_exit_sendmsg", "syscalls/sys_exit_sendto":
		return "syscalls/sys_exit_write"
	case "syscalls/sys_exit_readv", "syscalls/sys_exit_recvmsg", "syscalls/sys_exit_recvfrom":
		return "syscalls/sys_exit_read"
	}
	return ""
}

// Separate verifier runs isolate failures before attach. MapReplacements
// duplicates handles, not maps: every hook uses the very same filters,
// pending syscall state, counters and ring buffer.
func (l *Loader) loadGroups(spec *ciliumebpf.CollectionSpec, write string, opts ciliumebpf.ProgramOptions) error {
	byHook := make(map[string]*ciliumebpf.ProgramSpec, len(spec.Programs))
	for _, p := range spec.Programs {
		byHook[strings.TrimPrefix(p.SectionName, "tracepoint/")] = p
	}
	var main *ciliumebpf.Collection
	for i, g := range captureGroups(write) {
		sub := *spec
		sub.Programs = make(map[string]*ciliumebpf.ProgramSpec, len(g.hooks))
		for _, hook := range g.hooks {
			if sharedHook(hook) != "" {
				continue
			}
			p := byHook[hook]
			if p == nil {
				return fmt.Errorf("missing embedded tracepoint %s", hook)
			}
			sub.Programs[p.Name] = p
		}
		options := ciliumebpf.CollectionOptions{Programs: opts}
		if i != 0 {
			options.MapReplacements = main.Maps
		}
		coll, err := ciliumebpf.NewCollectionWithOptions(&sub, options)
		if err != nil {
			if i == 0 {
				logTracepointHelpers()
				return loadError(g.name, err)
			}
			l.disableGroup(g.name, loadError(g.name, err))
			continue
		}
		if i == 0 {
			main = coll
			defer main.Close()
		}
		err = l.attachGroup(g, func(hook string) (io.Closer, error) {
			category, name, _ := strings.Cut(hook, "/")
			owner := coll
			if shared := sharedHook(hook); shared != "" {
				hook, owner = shared, main
			}
			return link.Tracepoint(category, name, owner.Programs[byHook[hook].Name], nil)
		})
		if i != 0 {
			// The links hold the programs alive after their FDs are closed.
			coll.Close()
		}
		if err != nil {
			return err
		}
	}
	if l.trackTCP {
		if err := l.attachTransport(spec, main, opts, captureGroup{"tcp", tcpPrograms[:]}); err != nil {
			return fmt.Errorf("TCP tracking requested but unavailable: %w", err)
		}
		for _, family := range udpFamilies {
			var fn *btf.Func
			if err := opts.KernelTypes.TypeByName(family.recv, &fn); err != nil {
				l.disableGroup(family.name, err)
				continue
			}
			count := udpPeerLayout(fn)
			if count == 0 {
				l.disableGroup(family.name, fmt.Errorf("unsupported %s peer layout", family.recv))
				continue
			}
			g := family.group(count)
			if err := l.attachTransport(spec, main, opts, g); err != nil {
				return err
			}
		}
	}
	if err := main.Assign(&l.objs); err != nil {
		return fmt.Errorf("assigning main maps: %w", err)
	}
	log.Printf("[BPF] attached=%d write=%s", len(l.links), write)
	return nil
}

var tcpPrograms = [...]string{"tcp_tx_begin", "tcp_tx_end", "tcp_rx_begin", "tcp_rx_end"}

type udpFamily struct{ name, prefix, recv string }

var udpFamilies = []udpFamily{
	{"udp4", "udp", "udp_recvmsg"},
	{"udp6", "udp6", "udpv6_recvmsg"},
}

func (f udpFamily) group(count int) captureGroup {
	return captureGroup{f.name, []string{f.prefix + "_tx", fmt.Sprintf("%s_rx%d", f.prefix, count)}}
}

// Admit no targets until both directions are attached. A missing optional
// address family must not leave a one-sided binding.
func (l *Loader) attachTransport(spec *ciliumebpf.CollectionSpec, main *ciliumebpf.Collection, opts ciliumebpf.ProgramOptions, g captureGroup) error {
	sub := *spec
	sub.Programs = make(map[string]*ciliumebpf.ProgramSpec, len(g.hooks))
	for _, name := range g.hooks {
		p := spec.Programs[name]
		if p == nil || p.Type != ciliumebpf.Tracing {
			return fmt.Errorf("missing tracing program %s", name)
		}
		sub.Programs[name] = p
	}
	coll, err := ciliumebpf.NewCollectionWithOptions(&sub, ciliumebpf.CollectionOptions{Programs: opts, MapReplacements: main.Maps})
	if err != nil {
		if g.name == "tcp" {
			return loadError(g.name, err)
		}
		l.disableGroup(g.name, loadError(g.name, err))
		return nil
	}
	defer coll.Close()
	return l.attachGroup(g, func(name string) (io.Closer, error) {
		return link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
	})
}

// Four arguments: length in msghdr. Five or six: final int *addr_len,
// optionally preceded by a separate noblock argument. Never use uname.
func udpPeerLayout(fn *btf.Func) int {
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) < 4 || len(proto.Params) > 6 {
		return 0
	}
	for i, name := range []string{"sock", "msghdr"} {
		ptr, ok := btf.UnderlyingType(proto.Params[i].Type).(*btf.Pointer)
		if !ok || btf.UnderlyingType(ptr.Target).TypeName() != name {
			return 0
		}
	}
	count := len(proto.Params)
	for i := 3; i < count; i++ {
		typ := btf.UnderlyingType(proto.Params[i].Type)
		if count > 4 && i == count-1 {
			ptr, ok := typ.(*btf.Pointer)
			if !ok {
				return 0
			}
			typ = btf.UnderlyingType(ptr.Target)
		}
		if n, ok := typ.(*btf.Int); !ok || n.Size != 4 {
			return 0
		}
	}
	return count
}

func (l *Loader) disableGroup(name string, err error) {
	l.unavailable = append(l.unavailable, name)
	log.Printf("[BPF] DEGRADED unavailable=%s: %v", name, err)
}

func (l *Loader) attachGroup(g captureGroup, attach func(string) (io.Closer, error)) error {
	start := len(l.links)
	for _, hook := range g.hooks {
		lnk, err := attach(hook)
		if err == nil {
			l.links = append(l.links, lnk)
			continue
		}
		err = fmt.Errorf("BPF probe=%s stage=attach tracepoint=%s: %w", g.name, hook, err)
		var rollback error
		for _, prev := range l.links[start:] {
			rollback = errors.Join(rollback, prev.Close())
		}
		l.links = l.links[:start]
		if g.name == "main" || g.name == "tcp" || rollback != nil {
			return errors.Join(err, rollback)
		}
		l.disableGroup(g.name, err)
		return nil
	}
	return nil
}
