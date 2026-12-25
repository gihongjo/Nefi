// Package k8s resolves host PIDs to Kubernetes namespace/pod names.
//
// 동작 원리:
//
//	/proc/<pid>/cgroup 에서 pod UID를 파싱하고,
//	k8s API로 해당 pod의 namespace와 이름을 조회한다.
//
//	API 호출 비용을 줄이기 위해 두 단계 캐시를 사용한다:
//	  1. podsByUID: 30초마다 갱신되는 노드 내 pod 목록 (UID → PodInfo)
//	  2. pidCache:  PID → PodInfo (pod가 재시작되면 무효화됨)
package k8s

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gihongjo/nefi/internal/model"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// PodInfo holds the Kubernetes identity of a container process.
type PodInfo struct {
	Namespace   string
	PodName     string
	Labels      map[string]string
	Annotations map[string]string
}

// ServiceInfo holds the Kubernetes identity of a Service.
type ServiceInfo struct {
	Namespace string
	Name      string
}

// NodeInfo holds the Kubernetes identity of a node endpoint.
type NodeInfo struct {
	Name string
}

type RefreshStatus struct {
	LastSuccess time.Time
	LastError   string
}

// Resolver maps host PIDs and pod IPs to Kubernetes pod metadata.
type Resolver struct {
	client       kubernetes.Interface
	nodeName     string
	podsByUID    map[string]*PodInfo     // pod UID → PodInfo  (this node only)
	podsByIP     map[string]*PodInfo     // pod IP  → PodInfo  (cluster-wide)
	servicesByIP map[string]*ServiceInfo // ClusterIP → ServiceInfo (cluster-wide)
	nodesByIP    map[string]*NodeInfo    // node IP → NodeInfo (cluster-wide)
	pidCache     map[uint32]*PodInfo     // pid     → PodInfo  (nil = not a pod)
	lastSuccess  time.Time
	lastError    string
	mu           sync.RWMutex
}

// NewResolver creates a resolver using the in-cluster kubeconfig.
// It performs an initial pod list fetch and starts a background refresh loop.
func NewResolver() (*Resolver, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("in-cluster config: %w", err)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("k8s client: %w", err)
	}

	r := &Resolver{
		client:       client,
		nodeName:     os.Getenv("NODE_NAME"),
		podsByUID:    make(map[string]*PodInfo),
		podsByIP:     make(map[string]*PodInfo),
		servicesByIP: make(map[string]*ServiceInfo),
		nodesByIP:    make(map[string]*NodeInfo),
		pidCache:     make(map[uint32]*PodInfo),
	}

	if err := r.refreshPodsWithStatus(); err != nil {
		return nil, fmt.Errorf("initial pod list: %w", err)
	}

	go r.runRefresh(30 * time.Second)

	return r, nil
}

// Resolve returns the PodInfo for the given host PID, or nil if the
// process is not running inside a Kubernetes pod.
func (r *Resolver) Resolve(pid uint32) *PodInfo {
	r.mu.RLock()
	if info, ok := r.pidCache[pid]; ok {
		r.mu.RUnlock()
		return info
	}
	r.mu.RUnlock()

	uid, _ := podUIDFromCgroup(pid)
	var info *PodInfo
	if uid != "" {
		r.mu.RLock()
		info = r.podsByUID[uid]
		r.mu.RUnlock()
	}

	r.mu.Lock()
	r.pidCache[pid] = info
	r.mu.Unlock()

	return info
}

// refreshPods fetches pods and services, rebuilding all lookup maps:
//   - podsByUID:    this node's pods only (UID → PodInfo), used for PID resolution
//   - podsByIP:     all cluster pods (IP → PodInfo), used for remote IP resolution
//   - servicesByIP: all cluster services (ClusterIP → ServiceInfo), fallback for DNAT'd traffic
//   - nodesByIP:    all cluster nodes (IP → NodeInfo), used for hostNetwork/node traffic
//
// pidCache is cleared so stale entries are re-resolved on next access.
func (r *Resolver) refreshPods() error {
	// Build local and remote indexes from the same snapshot. The cluster
	// list already contains every local pod, including hostNetwork pods.
	allPods, err := r.client.CoreV1().Pods("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return err
	}

	// Fetch all services for ClusterIP → service name resolution.
	// connect() syscall에서 캡처한 remote IP가 DNAT 전 ClusterIP일 때 사용된다.
	allSvcs, err := r.client.CoreV1().Services("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return err
	}

	// Fetch all nodes for node IP → node endpoint resolution.
	allNodes, err := r.client.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return err
	}

	newByUID := make(map[string]*PodInfo)
	newByIP := make(map[string]*PodInfo, len(allPods.Items))
	for i := range allPods.Items {
		pod := &allPods.Items[i]
		var info *PodInfo
		if r.nodeName == "" || pod.Spec.NodeName == r.nodeName {
			info = podInfoFromPod(pod)
			newByUID[string(pod.UID)] = info
		}
		// hostNetwork pods share the node IP, so using their PodIP for remote
		// endpoint lookup can turn node traffic into an arbitrary infra pod edge.
		if pod.Spec.HostNetwork {
			continue
		}
		podIPs := pod.Status.PodIPs
		if len(podIPs) == 0 && pod.Status.PodIP != "" {
			podIPs = []corev1.PodIP{{IP: pod.Status.PodIP}}
		}
		for _, podIP := range podIPs {
			if addr := model.CanonicalRemoteAddress(podIP.IP, 0); addr != "" {
				if info == nil {
					info = podInfoFromPod(pod)
				}
				newByIP[addr] = info
			}
		}
	}

	newByServiceIP := make(map[string]*ServiceInfo, len(allSvcs.Items))
	for i := range allSvcs.Items {
		svc := &allSvcs.Items[i]
		clusterIPs := svc.Spec.ClusterIPs
		if len(clusterIPs) == 0 && svc.Spec.ClusterIP != "" {
			clusterIPs = []string{svc.Spec.ClusterIP}
		}
		for _, ip := range clusterIPs {
			if ip == "None" {
				continue
			}
			if addr := model.CanonicalRemoteAddress(ip, 0); addr != "" {
				newByServiceIP[addr] = &ServiceInfo{Namespace: svc.Namespace, Name: svc.Name}
			}
		}
	}

	newByNodeIP := make(map[string]*NodeInfo, len(allNodes.Items))
	for i := range allNodes.Items {
		node := &allNodes.Items[i]
		for _, addr := range node.Status.Addresses {
			if addr.Type != corev1.NodeInternalIP && addr.Type != corev1.NodeExternalIP {
				continue
			}
			if canonical := model.CanonicalRemoteAddress(addr.Address, 0); canonical != "" {
				newByNodeIP[canonical] = &NodeInfo{Name: node.Name}
			}
		}
	}

	r.mu.Lock()
	r.podsByUID = newByUID
	r.podsByIP = newByIP
	r.servicesByIP = newByServiceIP
	r.nodesByIP = newByNodeIP
	r.pidCache = make(map[uint32]*PodInfo)
	r.mu.Unlock()

	return nil
}

func podInfoFromPod(pod *corev1.Pod) *PodInfo {
	return &PodInfo{
		Namespace:   pod.Namespace,
		PodName:     pod.Name,
		Labels:      cloneStringMap(pod.Labels),
		Annotations: cloneStringMap(pod.Annotations),
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ResolvePeer uses one consistent cache generation for all endpoint kinds.
// Callers pass canonical addresses from the binary event or socket decoder.
func (r *Resolver) ResolvePeer(address string) (namespace, name, kind string) {
	if address == "" || r == nil {
		return "", "", ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if p := r.podsByIP[address]; p != nil {
		return p.Namespace, p.PodName, model.EndpointKindWorkload
	}
	if s := r.servicesByIP[address]; s != nil {
		return s.Namespace, s.Name, model.EndpointKindService
	}
	if n := r.nodesByIP[address]; n != nil {
		return model.NodeEndpointNamespace, n.Name, model.EndpointKindNode
	}
	return "", "", ""
}

// ResolveIP returns the PodInfo for the given remote IP (host byte order),
// or nil if no pod with that IP is known.
// ip is in host byte order as returned by bpf_ntohl in the BPF program.
func (r *Resolver) ResolveIP(ip uint32) *PodInfo {
	return r.ResolveAddress(model.IPv4Address(ip))
}

// ResolveAddress returns Pod metadata for a canonical IPv4 or IPv6 address.
func (r *Resolver) ResolveAddress(address string) *PodInfo {
	address = model.CanonicalRemoteAddress(address, 0)
	if address == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.podsByIP[address]
}

// ResolveServiceIP returns the ServiceInfo for the given ClusterIP (host byte order),
// or nil if no service with that IP is known.
// connect() syscall이 DNAT 전 ClusterIP를 캡처하는 경우의 fallback으로 사용된다.
func (r *Resolver) ResolveServiceIP(ip uint32) *ServiceInfo {
	return r.ResolveServiceAddress(model.IPv4Address(ip))
}

// ResolveServiceAddress returns Service metadata for a canonical ClusterIP.
func (r *Resolver) ResolveServiceAddress(address string) *ServiceInfo {
	address = model.CanonicalRemoteAddress(address, 0)
	if address == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.servicesByIP[address]
}

// ResolveNodeIP returns the NodeInfo for the given node IP (host byte order),
// or nil if the IP is not a known node InternalIP/ExternalIP.
func (r *Resolver) ResolveNodeIP(ip uint32) *NodeInfo {
	return r.ResolveNodeAddress(model.IPv4Address(ip))
}

// ResolveNodeAddress returns Node metadata for a canonical InternalIP or ExternalIP.
func (r *Resolver) ResolveNodeAddress(address string) *NodeInfo {
	address = model.CanonicalRemoteAddress(address, 0)
	if address == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.nodesByIP[address]
}

func (r *Resolver) runRefresh(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		_ = r.refreshPodsWithStatus()
	}
}

func (r *Resolver) RefreshStatus() RefreshStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return RefreshStatus{
		LastSuccess: r.lastSuccess,
		LastError:   r.lastError,
	}
}

func (r *Resolver) refreshPodsWithStatus() error {
	now := time.Now()
	err := r.refreshPods()

	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.lastError = err.Error()
		return err
	}
	r.lastSuccess = now
	r.lastError = ""
	return nil
}

// podUIDFromCgroup reads /proc/<pid>/cgroup and extracts the Kubernetes
// pod UID from the cgroup path.
//
// Supported formats:
//
//	cgroup v1: /kubepods/burstable/pod<uid>/<container-id>
//	cgroup v2: /kubepods.slice/.../kubepods-burstable-pod<uid-underscored>.slice/...
func podUIDFromCgroup(pid uint32) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// format: <hierarchy-id>:<controllers>:<cgroup-path>
		parts := strings.SplitN(scanner.Text(), ":", 3)
		if len(parts) != 3 {
			continue
		}
		if uid := extractPodUID(parts[2]); uid != "" {
			return uid, nil
		}
	}
	return "", scanner.Err()
}

// extractPodUID parses a pod UID from a cgroup path string.
func extractPodUID(cgroupPath string) string {
	// cgroup v1: .../pod<uid>/...
	if idx := strings.Index(cgroupPath, "/pod"); idx >= 0 {
		rest := cgroupPath[idx+4:]
		end := strings.IndexByte(rest, '/')
		if end < 0 {
			end = len(rest)
		}
		uid := rest[:end]
		if isValidUID(uid) {
			return uid
		}
	}

	// cgroup v2 systemd: ...-pod<uid-underscored>.slice/...
	// systemd escapes dashes in unit names as underscores
	if idx := strings.Index(cgroupPath, "-pod"); idx >= 0 {
		rest := cgroupPath[idx+4:]
		end := strings.IndexByte(rest, '.')
		if end < 0 {
			end = len(rest)
		}
		uid := strings.ReplaceAll(rest[:end], "_", "-")
		if isValidUID(uid) {
			return uid
		}
	}

	return ""
}

// isValidUID checks whether s looks like a Kubernetes UID (UUID format).
func isValidUID(s string) bool {
	return len(s) == 36 && strings.Count(s, "-") == 4
}
