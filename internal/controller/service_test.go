// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
)

const ns = "berth-system"

func readyNode(name, ip4, ip6 string, lbl map[string]string, ready bool) *corev1.Node {
	st := corev1.ConditionTrue
	if !ready {
		st = corev1.ConditionFalse
	}
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbl},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: st}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip4}, {Type: corev1.NodeInternalIP, Address: ip6}},
		}}
}

func agentPod(node string, ready bool, steering ...string) *corev1.Pod {
	st := corev1.ConditionTrue
	if !ready {
		st = corev1.ConditionFalse
	}
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "berth-agent-" + node, Namespace: ns, Labels: map[string]string{"app.kubernetes.io/name": "berth-agent"},
		Annotations: map[string]string{egressv1.AnnotationSteering: strings.Join(steering, ",")}},
		Spec:   corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}}}}
}

func svcSetup(t *testing.T, objs ...client.Object) (*Reconciler, client.Client, *record.FakeRecorder) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&egressv1.EgressNAT{}, &corev1.Service{}).WithObjects(objs...).Build()
	rec := record.NewFakeRecorder(50)
	return &Reconciler{Client: c, Recorder: rec, Namespace: ns}, c, rec
}

func svcEgress() *egressv1.EgressNAT {
	e := mkEgress("web", "192.0.2.10", "2001:db8::10")
	e.UID = "uid-web"
	e.Spec.GatewayNodeSelector = map[string]string{"gw": "true"}
	e.Spec.Announce = &egressv1.Announce{Mode: egressv1.AnnounceService}
	return e
}

func reconcileOK(t *testing.T, r *Reconciler) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
}

func drain(rec *record.FakeRecorder) string {
	var out []string
	for {
		select {
		case ev := <-rec.Events:
			out = append(out, ev)
		default:
			return strings.Join(out, "\n")
		}
	}
}

func TestServiceModeServiceAndEndpoints(t *testing.T) {
	gw := map[string]string{"gw": "true"}
	r, c, rec := svcSetup(t, svcEgress(),
		readyNode("n1", "10.0.0.1", "fc00::1", gw, true), readyNode("n2", "10.0.0.2", "fc00::2", gw, true),
		readyNode("n3", "10.0.0.3", "fc00::3", nil, true), readyNode("n4", "10.0.0.4", "fc00::4", gw, false),
		readyNode("n5", "10.0.0.5", "fc00::5", gw, true),
		agentPod("n1", true, "other", "web"), agentPod("n2", false, "web"), agentPod("n3", true, "web"), agentPod("n4", true, "web"),
		agentPod("n5", true, "other")) // n5: agent ready but not steering web yet
	reconcileOK(t, r)
	ctx := context.Background()
	var svc corev1.Service
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.Type != corev1.ServiceTypeLoadBalancer || svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal ||
		*svc.Spec.IPFamilyPolicy != corev1.IPFamilyPolicyRequireDualStack || len(svc.Spec.IPFamilies) != 2 || svc.Spec.IPFamilies[0] != corev1.IPv4Protocol ||
		*svc.Spec.AllocateLoadBalancerNodePorts || svc.Spec.Selector != nil || len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Port != 9 {
		t.Fatalf("service spec: %+v", svc.Spec)
	}
	for _, k := range RequestAnnotations {
		if svc.Annotations[k] != "192.0.2.10,2001:db8::10" {
			t.Fatalf("annotation %s=%q", k, svc.Annotations[k])
		}
	}
	if len(svc.OwnerReferences) != 1 || svc.OwnerReferences[0].UID != "uid-web" || svc.Labels[LabelManagedBy] != managedByValue || svc.Labels[ServiceProxyNameLabel] != "berth" {
		t.Fatalf("ownership: %+v %v", svc.OwnerReferences, svc.Labels)
	}
	for fam, want := range map[string]string{"ipv4": "10.0.0.1/n1/true 10.0.0.2/n2/false 10.0.0.4/n4/false 10.0.0.5/n5/false", "ipv6": "fc00::1/n1/true fc00::2/n2/false fc00::4/n4/false fc00::5/n5/false"} {
		var es discoveryv1.EndpointSlice
		if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web-" + fam}, &es); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, ep := range es.Endpoints {
			got = append(got, ep.Addresses[0]+"/"+*ep.NodeName+"/"+map[bool]string{true: "true", false: "false"}[*ep.Conditions.Ready])
		}
		if strings.Join(got, " ") != want || es.Labels[discoveryv1.LabelServiceName] != "berth-web" || es.Labels[discoveryv1.LabelManagedBy] != EndpointSliceManager {
			t.Fatalf("%s endpoints %v labels %v", fam, got, es.Labels)
		}
	}
	// nothing assigned yet
	var e egressv1.EgressNAT
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, &e)
	cond := meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionLoadBalancerAssigned)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "Pending" || len(e.Status.SteeringNodes) != 0 ||
		e.Status.LoadBalancer == nil || e.Status.LoadBalancer.Service != ns+"/berth-web" || meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionGatewayElected) != nil {
		t.Fatalf("pending status: %+v", e.Status)
	}
	if ev := drain(rec); !strings.Contains(ev, "LoadBalancerNotAssigned") {
		t.Fatalf("events: %s", ev)
	}
	// the implementation assigns v4 only, plus a foreign address
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}, {IP: "198.51.100.1"}}
	if err := c.Status().Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
	reconcileOK(t, r)
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, &e)
	cond = meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionLoadBalancerAssigned)
	if cond.Reason != "PartiallyAssigned" || !strings.Contains(cond.Message, "198.51.100.1") || strings.Join(e.Status.SteeringNodes, ",") != "n1" {
		t.Fatalf("partial: %+v %v", cond, e.Status.SteeringNodes)
	}
	if as := e.AssignedEgressIPs(); !as[egressv1.FamilyIPv4] || as[egressv1.FamilyIPv6] {
		t.Fatalf("assigned %v", as)
	}
	// both assigned
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}, {IP: "2001:db8::10"}}
	_ = c.Status().Update(ctx, &svc)
	reconcileOK(t, r)
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, &e)
	if cond = meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionLoadBalancerAssigned); cond.Status != metav1.ConditionTrue {
		t.Fatalf("assigned: %+v", cond)
	}
	if ev := drain(rec); !strings.Contains(ev, "Normal LoadBalancerAssigned") {
		t.Fatalf("events: %s", ev)
	}
}

func TestServiceModeUpdatesAndSwitchBack(t *testing.T) {
	ctx := context.Background()
	e := svcEgress()
	r, c, _ := svcSetup(t, e, readyNode("n1", "10.0.0.1", "fc00::1", map[string]string{"gw": "true"}, true), agentPod("n1", true, "web"))
	reconcileOK(t, r)
	var svc corev1.Service
	_ = c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc)
	// someone else annotates the Service (MetalLB does): kept
	svc.Annotations["metallb.io/ip-allocated-from-pool"] = "pool"
	_ = c.Update(ctx, &svc)
	// user override of a request annotation, an extra one, labels, Cluster
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, e)
	e.Spec.Announce.Service = &egressv1.ServiceAnnounce{Annotations: map[string]string{"metallb.io/loadBalancerIPs": "192.0.2.10", "x/y": "z"},
		Labels: map[string]string{"pool": "egress"}, ExternalTrafficPolicy: "Cluster"}
	_ = c.Update(ctx, e)
	reconcileOK(t, r)
	_ = c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc)
	if svc.Annotations["metallb.io/loadBalancerIPs"] != "192.0.2.10" || svc.Annotations["x/y"] != "z" || svc.Annotations["metallb.io/ip-allocated-from-pool"] != "pool" ||
		svc.Labels["pool"] != "egress" || svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyCluster {
		t.Fatalf("update: %v %v %v", svc.Annotations, svc.Labels, svc.Spec.ExternalTrafficPolicy)
	}
	// removing the user annotation / label removes it again; foreign ones stay
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, e)
	e.Spec.Announce.Service = nil
	_ = c.Update(ctx, e)
	reconcileOK(t, r)
	_ = c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc)
	if _, ok := svc.Annotations["x/y"]; ok || svc.Labels["pool"] != "" || svc.Labels[ServiceProxyNameLabel] != "berth" || svc.Annotations["metallb.io/ip-allocated-from-pool"] != "pool" ||
		svc.Annotations["metallb.io/loadBalancerIPs"] != "192.0.2.10,2001:db8::10" {
		t.Fatalf("cleanup of managed keys: %v %v", svc.Annotations, svc.Labels)
	}
	// a new loadBalancerClass re-creates the Service
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, e)
	cls := "kube-vip.io/kube-vip-class"
	e.Spec.Announce.Service = &egressv1.ServiceAnnounce{LoadBalancerClass: &cls}
	_ = c.Update(ctx, e)
	res, err := r.Reconcile(ctx, reconcile.Request{})
	if err != nil || res.RequeueAfter > 2e9 {
		t.Fatalf("recreate: %v %v", res, err)
	}
	reconcileOK(t, r)
	_ = c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc)
	if svc.Spec.LoadBalancerClass == nil || *svc.Spec.LoadBalancerClass != cls {
		t.Fatalf("class: %v", svc.Spec.LoadBalancerClass)
	}
	// back to Builtin: Service gone, announce status cleared
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, e)
	e.Spec.Announce = nil
	_ = c.Update(ctx, e)
	reconcileOK(t, r)
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc); err == nil {
		t.Fatal("Service must be deleted after switching to Builtin")
	}
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, e)
	if e.Status.LoadBalancer != nil || meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionLoadBalancerAssigned) != nil ||
		meta.FindStatusCondition(e.Status.Conditions, egressv1.ConditionGatewayElected) == nil {
		t.Fatalf("builtin status: %+v", e.Status)
	}
}

func TestServiceNameAndPort(t *testing.T) {
	if n := ServiceName("web"); n != "berth-web" {
		t.Fatal(n)
	}
	long := strings.Repeat("a", 70)
	for _, in := range []string{"a.b", "a-b", long, "x." + long} {
		n := ServiceName(in)
		if len(n) > 63 || strings.Contains(n, ".") || strings.HasSuffix(n, "-") {
			t.Fatalf("%q -> %q", in, n)
		}
	}
	if ServiceName("a.b") == ServiceName("a-b") {
		t.Fatal("collision")
	}
	s := &egressv1.EgressNATSpec{}
	if ServicePort(s) != 9 {
		t.Fatal(ServicePort(s))
	}
	s.PortRange = egressv1.PortRange{Min: 5, Max: 65535}
	if ServicePort(s) != 4 {
		t.Fatal(ServicePort(s))
	}
	s.PortRange = egressv1.PortRange{Min: 1, Max: 60000}
	if ServicePort(s) != 60001 {
		t.Fatal(ServicePort(s))
	}
}

// An API error while updating the Service must not flap the reported
// assignment (agents would stop steering).
func TestServiceErrorKeepsAssignment(t *testing.T) {
	ctx := context.Background()
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	fail := false
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&egressv1.EgressNAT{}, &corev1.Service{}).
		WithObjects(svcEgress(), readyNode("n1", "10.0.0.1", "fc00::1", map[string]string{"gw": "true"}, true), agentPod("n1", true, "web")).
		WithInterceptorFuncs(interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*corev1.Service); ok && fail {
				return apierrors.NewConflict(corev1.Resource("services"), obj.GetName(), nil)
			}
			return cl.Update(ctx, obj, opts...)
		}}).Build()
	r := &Reconciler{Client: c, Recorder: record.NewFakeRecorder(50), Namespace: ns}
	reconcileOK(t, r)
	var svc corev1.Service
	_ = c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "berth-web"}, &svc)
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}, {IP: "2001:db8::10"}}
	_ = c.Status().Update(ctx, &svc)
	reconcileOK(t, r)
	// a change that needs a Service update, which now fails
	var e egressv1.EgressNAT
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, &e)
	e.Spec.Announce.Service = &egressv1.ServiceAnnounce{Labels: map[string]string{"x": "y"}}
	_ = c.Update(ctx, &e)
	fail = true
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err == nil {
		t.Fatal("want the update error")
	}
	_ = c.Get(ctx, client.ObjectKey{Name: "web"}, &e)
	if !e.AssignedEgressIPs()[egressv1.FamilyIPv4] || len(e.Status.SteeringNodes) != 1 {
		t.Fatalf("status flapped: %+v", e.Status)
	}
}
