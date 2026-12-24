//go:build nefi_diagnostic

package k8s

// DiagnosticResolver exercises the cache-hit path without cluster credentials.
func DiagnosticResolver(pids ...uint32) *Resolver {
	pod := &PodInfo{Namespace: "fixture", PodName: "generator"}
	cache := make(map[uint32]*PodInfo, len(pids))
	for _, pid := range pids {
		cache[pid] = pod
	}
	return &Resolver{pidCache: cache, podsByIP: map[string]*PodInfo{"127.0.0.1": pod}}
}
