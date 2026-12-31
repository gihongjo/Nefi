package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	ciliumebpf "github.com/cilium/ebpf"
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

// The entry hooks normalize arguments into the same two maps. All eight
// exits read just ctx->ret, so use one verified program per direction.
// Each tracepoint still gets its own link owned by its original group.
func sharedExit(hook string) string {
	switch hook {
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
			if sharedExit(hook) != "" {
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
			if exit := sharedExit(hook); exit != "" {
				hook, owner = exit, main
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
		if err := l.attachTCP(spec, main, opts); err != nil {
			return fmt.Errorf("TCP tracking requested but unavailable: %w", err)
		}
	}
	if err := main.Assign(&l.objs); err != nil {
		return fmt.Errorf("assigning main maps: %w", err)
	}
	log.Printf("[BPF] attached=%d write=%s", len(l.links), write)
	return nil
}

var tcpPrograms = [...]string{"tcp_tx_begin", "tcp_tx_end", "tcp_rx_begin", "tcp_rx_end"}

// Attach all four hooks before admitting any targets. On failure the caller
// closes every link, rather than mixing partial evidence with FD correlation.
func (l *Loader) attachTCP(spec *ciliumebpf.CollectionSpec, main *ciliumebpf.Collection, opts ciliumebpf.ProgramOptions) error {
	sub := *spec
	sub.Programs = make(map[string]*ciliumebpf.ProgramSpec, len(tcpPrograms))
	for _, name := range tcpPrograms {
		p := spec.Programs[name]
		if p == nil || p.Type != ciliumebpf.Tracing {
			return fmt.Errorf("missing TCP program %s", name)
		}
		sub.Programs[name] = p
	}
	coll, err := ciliumebpf.NewCollectionWithOptions(&sub, ciliumebpf.CollectionOptions{Programs: opts, MapReplacements: main.Maps})
	if err != nil {
		return loadError("tcp", err)
	}
	defer coll.Close()
	for _, name := range tcpPrograms {
		lnk, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		l.links = append(l.links, lnk)
	}
	return nil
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
		if g.name == "main" || rollback != nil {
			return errors.Join(err, rollback)
		}
		l.disableGroup(g.name, err)
		return nil
	}
	return nil
}
