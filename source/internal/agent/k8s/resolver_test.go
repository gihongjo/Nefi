package k8s

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gihongjo/nefi/internal/model"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func BenchmarkRefreshPods(b *testing.B) {
	var objects []runtime.Object
	for i := range 200 {
		p := normalPod()
		p.Name = fmt.Sprintf("pod-%d", i)
		p.UID = types.UID(p.Name)
		p.Labels = map[string]string{"app": "fixture"}
		p.Annotations = map[string]string{"nefi.io/grpc-uprobe": "enabled"}
		if i >= 130 {
			p.Spec.NodeName = "node-b"
		}
		p.Status.PodIP = fmt.Sprintf("10.1.2.%d", i+1)
		objects = append(objects, p)
	}
	client := fake.NewSimpleClientset(objects...)
	r := &Resolver{client: client, nodeName: "node-a"}
	b.ReportAllocs()
	for b.Loop() {
		if err := r.refreshPods(); err != nil {
			b.Fatal(err)
		}
		client.ClearActions()
	}
}

func TestRefreshPodsSkipsHostNetworkPodsForRemoteIPResolution(t *testing.T) {
	r := &Resolver{
		client:       fake.NewSimpleClientset(normalPod(), hostNetworkPod("kube-system", "calico-node"), hostNetworkPod("nefi", "nefi-agent"), node()),
		nodeName:     "node-a",
		podsByUID:    make(map[string]*PodInfo),
		podsByIP:     make(map[string]*PodInfo),
		servicesByIP: make(map[string]*ServiceInfo),
		nodesByIP:    make(map[string]*NodeInfo),
		pidCache:     make(map[uint32]*PodInfo),
	}

	if err := r.refreshPods(); err != nil {
		t.Fatalf("refreshPods: %v", err)
	}

	if got := r.ResolveIP(ipv4HostOrder(10, 100, 193, 17)); got == nil || got.Namespace != "default" || got.PodName != "grpcbin" {
		t.Fatalf("normal pod lookup = %#v, want default/grpcbin", got)
	}
	if got := r.ResolveIP(ipv4HostOrder(192, 168, 0, 6)); got != nil {
		t.Fatalf("hostNetwork node IP resolved to %#v, want nil", got)
	}
	if got := r.podsByUID[string(types.UID("host-nefi-agent"))]; got == nil || got.Namespace != "nefi" || got.PodName != "nefi-agent" {
		t.Fatalf("hostNetwork pod should remain available for PID UID resolution, got %#v", got)
	}
	if got := r.ResolveNodeIP(ipv4HostOrder(192, 168, 0, 6)); got == nil || got.Name != "node-a" {
		t.Fatalf("node IP lookup = %#v, want node-a", got)
	}
}

func TestRefreshSeparatesLocalPIDsFromClusterPeers(t *testing.T) {
	remote := normalPod()
	remote.Spec.NodeName = "node-b"
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "svc"},
		Spec:       corev1.ServiceSpec{ClusterIPs: []string{"10.100.193.17", "2001:db8::20", "192.168.0.6"}},
	}
	client := fake.NewSimpleClientset(remote, hostNetworkPod("nefi", "agent"), node(), service)
	r := &Resolver{client: client, nodeName: "node-a", pidCache: map[uint32]*PodInfo{77: {PodName: "stale"}}}
	if err := r.refreshPods(); err != nil {
		t.Fatal(err)
	}
	if len(r.pidCache) != 0 || len(r.podsByUID) != 1 || r.podsByUID["host-agent"] == nil {
		t.Fatal("local PID cache included stale or off-node identities")
	}
	for _, tc := range []struct{ address, name, kind string }{
		{"10.100.193.17", "grpcbin", model.EndpointKindWorkload},
		{"2001:db8::20", "svc", model.EndpointKindService},
		{"192.168.0.6", "svc", model.EndpointKindService},
		{"10.1.2.3", "", ""},
	} {
		if _, name, kind := r.ResolvePeer(tc.address); name != tc.name || kind != tc.kind {
			t.Fatalf("%s: %s/%s", tc.address, kind, name)
		}
	}
	r.nodeName = ""
	if err := r.refreshPods(); err != nil || len(r.podsByUID) != 2 {
		t.Fatalf("unscoped refresh: %v, %d pods", err, len(r.podsByUID))
	}
}

func TestRefreshPodsPreservesPodMetadata(t *testing.T) {
	pod := normalPod()
	pod.Labels = map[string]string{"app": "grpcbin"}
	pod.Annotations = map[string]string{"nefi.io/grpc-uprobe": "enabled"}

	r := &Resolver{
		client:       fake.NewSimpleClientset(pod, node()),
		nodeName:     "node-a",
		podsByUID:    make(map[string]*PodInfo),
		podsByIP:     make(map[string]*PodInfo),
		servicesByIP: make(map[string]*ServiceInfo),
		nodesByIP:    make(map[string]*NodeInfo),
		pidCache:     make(map[uint32]*PodInfo),
	}

	if err := r.refreshPods(); err != nil {
		t.Fatalf("refreshPods: %v", err)
	}

	info := r.podsByUID[string(types.UID("normal-grpcbin"))]
	if info == nil {
		t.Fatalf("pod UID lookup returned nil")
	}
	if got := info.Labels["app"]; got != "grpcbin" {
		t.Fatalf("label app = %q, want grpcbin", got)
	}
	if got := info.Annotations["nefi.io/grpc-uprobe"]; got != "enabled" {
		t.Fatalf("annotation nefi.io/grpc-uprobe = %q, want enabled", got)
	}

	pod.Labels["app"] = "mutated"
	pod.Annotations["nefi.io/grpc-uprobe"] = "disabled"
	if got := info.Labels["app"]; got != "grpcbin" {
		t.Fatalf("stored label was mutated through source pod map: %q", got)
	}
	if got := info.Annotations["nefi.io/grpc-uprobe"]; got != "enabled" {
		t.Fatalf("stored annotation was mutated through source pod map: %q", got)
	}
}

func TestRefreshPodsIndexesDualStackAddresses(t *testing.T) {
	pod := normalPod()
	pod.Status.PodIPs = []corev1.PodIP{{IP: "10.100.193.17"}, {IP: "2001:0db8::17"}}
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "grpcbin"},
		Spec: corev1.ServiceSpec{
			ClusterIP:  "10.96.0.17",
			ClusterIPs: []string{"10.96.0.17", "2001:0db8::96"},
		},
	}
	dualNode := node()
	dualNode.Status.Addresses = append(dualNode.Status.Addresses,
		corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "2001:0db8::6"})
	r := &Resolver{
		client:       fake.NewSimpleClientset(pod, service, dualNode),
		nodeName:     "node-a",
		podsByUID:    make(map[string]*PodInfo),
		podsByIP:     make(map[string]*PodInfo),
		servicesByIP: make(map[string]*ServiceInfo),
		nodesByIP:    make(map[string]*NodeInfo),
		pidCache:     make(map[uint32]*PodInfo),
	}

	if err := r.refreshPods(); err != nil {
		t.Fatalf("refreshPods: %v", err)
	}
	if got := r.ResolveAddress("2001:db8::17"); got == nil || got.PodName != "grpcbin" {
		t.Fatalf("IPv6 pod lookup = %#v, want grpcbin", got)
	}
	if got := r.ResolveServiceAddress("2001:db8::96"); got == nil || got.Name != "grpcbin" {
		t.Fatalf("IPv6 service lookup = %#v, want grpcbin", got)
	}
	if got := r.ResolveNodeAddress("2001:db8::6"); got == nil || got.Name != "node-a" {
		t.Fatalf("IPv6 node lookup = %#v, want node-a", got)
	}
}

func TestRefreshPodsWithStatusRecordsSuccessAndError(t *testing.T) {
	r := &Resolver{
		client:       fake.NewSimpleClientset(normalPod(), node()),
		nodeName:     "node-a",
		podsByUID:    make(map[string]*PodInfo),
		podsByIP:     make(map[string]*PodInfo),
		servicesByIP: make(map[string]*ServiceInfo),
		nodesByIP:    make(map[string]*NodeInfo),
		pidCache:     make(map[uint32]*PodInfo),
	}

	if err := r.refreshPodsWithStatus(); err != nil {
		t.Fatalf("refreshPodsWithStatus: %v", err)
	}
	status := r.RefreshStatus()
	if status.LastSuccess.IsZero() {
		t.Fatalf("last success should be recorded")
	}
	if status.LastError != "" {
		t.Fatalf("last error after success = %q, want empty", status.LastError)
	}

	client := fake.NewSimpleClientset()
	client.Fake.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("temporary pod list failure")
	})
	r.client = client

	if err := r.refreshPodsWithStatus(); err == nil {
		t.Fatalf("refreshPodsWithStatus should fail")
	}
	status = r.RefreshStatus()
	if status.LastError != "temporary pod list failure" {
		t.Fatalf("last error = %q, want temporary pod list failure", status.LastError)
	}
	if status.LastSuccess.IsZero() {
		t.Fatalf("last success should be preserved after a later error")
	}
}

func normalPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "grpcbin",
			UID:       types.UID("normal-grpcbin"),
		},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
		},
		Status: corev1.PodStatus{
			PodIP: "10.100.193.17",
		},
	}
}

func hostNetworkPod(namespace, name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			UID:       types.UID("host-" + name),
		},
		Spec: corev1.PodSpec{
			HostNetwork: true,
			NodeName:    "node-a",
		},
		Status: corev1.PodStatus{
			PodIP: "192.168.0.6",
		},
	}
}

func node() *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node-a",
		},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "192.168.0.6"},
			},
		},
	}
}

func ipv4HostOrder(a, b, c, d uint32) uint32 {
	return a<<24 | b<<16 | c<<8 | d
}
