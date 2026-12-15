// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package controller

// Announce mode Service: one Service of type LoadBalancer per EgressNAT in
// the controller's namespace, requesting exactly the egress IPs, without a
// selector; the controller maintains its EndpointSlices itself, with one
// endpoint per node of gatewayNodeSelector (address: the node's InternalIP,
// nodeName set, ready while the node and its berth agent are ready). With
// externalTrafficPolicy Local the load-balancer implementation announces the
// addresses only from nodes with a ready local endpoint: MetalLB (L2: one
// elected node; BGP: every such node, ECMP), kube-vip (svc_election: the
// leader is elected among them) and Cilium (L2 announcements) all follow the
// endpoints' nodeName. See docs/announcement.md.

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
)

const (
	// LabelManagedBy marks the Services the controller owns.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	managedByValue = "berth-controller"
	// AnnotationEgressNAT names the EgressNAT of a generated Service.
	AnnotationEgressNAT = "egress.berth.dev/egressnat"
	// annotations recording which annotation / label keys the controller set
	// (so that it removes them again, and leaves everyone else's alone)
	annotationManagedAnnotations = "egress.berth.dev/managed-annotations"
	annotationManagedLabels      = "egress.berth.dev/managed-labels"
	// EndpointSliceManager is the endpointslice.kubernetes.io/managed-by value.
	EndpointSliceManager = "berth-controller.egress.berth.dev"
	// ServicePortName is the name of the Service's only (declared, unused) port.
	ServicePortName = "berth"
)

// ServiceProxyNameLabel (service.kubernetes.io/service-proxy-name) set on a
// Service makes kube-proxy (iptables, nftables, IPVS) and Cilium's kube-proxy
// replacement ignore it: no rules for the egress IPs at all (IPVS would bind
// them to kube-ipvs0 on every node, Cilium's BPF datapath would drop the
// return traffic as "Service backend not found"). Load-balancer
// implementations (MetalLB, kube-vip) do not look at it. berth is the
// "proxy" of these Services.
const ServiceProxyNameLabel = "service.kubernetes.io/service-proxy-name"

// ServiceProxyName is the value of ServiceProxyNameLabel.
const ServiceProxyName = "berth"

// RequestAnnotations are the annotations the controller sets to the egress
// IPs (comma separated) to request exactly them from the implementations it
// knows. spec.announce.service.annotations overrides a key.
var RequestAnnotations = []string{"metallb.io/loadBalancerIPs", "kube-vip.io/loadbalancerIPs", "lbipam.cilium.io/ips"}

// ServiceName is the name of the Service of an EgressNAT: "berth-<name>", or
// a shortened name with a hash when that is not a valid DNS-1035 label (dots,
// more than 63 characters).
func ServiceName(egress string) string {
	n := "berth-" + egress
	if len(n) <= validation.DNS1035LabelMaxLength && len(validation.IsDNS1035Label(n)) == 0 {
		return n
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(egress))
	short := strings.ReplaceAll(egress, ".", "-")
	if len(short) > 40 {
		short = short[:40]
	}
	return fmt.Sprintf("berth-%s-%08x", strings.TrimRight(short, "-"), h.Sum32())
}

// ServicePort is the port declared on the Service: never used for traffic
// (packets to the egress IP outside every block are dropped before
// kube-proxy sees them), chosen outside the egress' port range if possible.
func ServicePort(s *egressv1.EgressNATSpec) int32 {
	minP, maxP, _ := s.EffectiveRange()
	switch {
	case minP > 9 || maxP < 9:
		return 9 // discard
	case minP > 1:
		return int32(minP - 1)
	case maxP < 65535:
		return int32(maxP + 1)
	}
	return 9
}

func familyOrder(ips map[egressv1.Family]netip.Addr) []egressv1.Family {
	var out []egressv1.Family
	for _, f := range []egressv1.Family{egressv1.FamilyIPv4, egressv1.FamilyIPv6} {
		if _, ok := ips[f]; ok {
			out = append(out, f)
		}
	}
	return out
}

// desiredService returns the Service the controller wants for e (valid, mode Service).
func desiredService(e *egressv1.EgressNAT, ns string) *corev1.Service {
	sa := e.Spec.ServiceAnnounceOrEmpty()
	ips, _ := e.Spec.ParseEgressIPs()
	fams := familyOrder(ips)
	var addrs []string
	var ipFams []corev1.IPFamily
	for _, f := range fams {
		addrs = append(addrs, ips[f].String())
		ipFams = append(ipFams, corev1.IPFamily(f))
	}
	ann := map[string]string{}
	for _, k := range RequestAnnotations {
		ann[k] = strings.Join(addrs, ",")
	}
	for k, v := range sa.Annotations {
		ann[k] = v
	}
	lbl := map[string]string{ServiceProxyNameLabel: ServiceProxyName}
	for k, v := range sa.Labels {
		lbl[k] = v
	}
	pol := corev1.IPFamilyPolicySingleStack
	if len(fams) == 2 {
		pol = corev1.IPFamilyPolicyRequireDualStack
	}
	if sa.IPFamilyPolicy != "" {
		pol = corev1.IPFamilyPolicy(sa.IPFamilyPolicy)
	}
	port := ServicePort(&e.Spec)
	f := false
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name: ServiceName(e.Name), Namespace: ns, Labels: lbl, Annotations: ann,
			OwnerReferences: []metav1.OwnerReference{ownerRef(e)},
		},
		Spec: corev1.ServiceSpec{
			Type:                          corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass:             sa.LoadBalancerClass,
			ExternalTrafficPolicy:         corev1.ServiceExternalTrafficPolicy(sa.EffectiveExternalTrafficPolicy()),
			IPFamilyPolicy:                &pol,
			IPFamilies:                    ipFams,
			AllocateLoadBalancerNodePorts: &f,
			Ports:                         []corev1.ServicePort{{Name: ServicePortName, Protocol: corev1.ProtocolTCP, Port: port, TargetPort: intstr.FromInt32(port)}},
		},
	}
	return svc
}

func ownerRef(e *egressv1.EgressNAT) metav1.OwnerReference {
	t := true
	return metav1.OwnerReference{APIVersion: egressv1.GroupVersion.String(), Kind: "EgressNAT", Name: e.Name, UID: e.UID, Controller: &t}
}

func ownedBy(o metav1.Object, e *egressv1.EgressNAT) bool {
	for _, r := range o.GetOwnerReferences() {
		if r.Kind == "EgressNAT" && r.UID == e.UID {
			return true
		}
	}
	return false
}

// mergeManaged sets want on cur (labels or annotations), removing the keys
// recorded in cur[record] that are no longer wanted, and records the keys.
func mergeManaged(cur, want map[string]string, record string, recordIn map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range cur {
		out[k] = v
	}
	for _, k := range strings.Split(recordIn[record], ",") {
		if _, ok := want[k]; !ok && k != "" {
			delete(out, k)
		}
	}
	keys := make([]string, 0, len(want))
	for k, v := range want {
		out[k] = v
		keys = append(keys, k)
	}
	sort.Strings(keys)
	recordIn[record] = strings.Join(keys, ",")
	return out
}

// svcResult is what ensureService learned for the status.
type svcResult struct {
	known      bool     // the Service was read: ingressIPs and steering are valid
	service    string   // namespace/name
	ingressIPs []string // status.loadBalancer.ingress
	steering   []string // ready endpoint nodes (before the assigned check)
}

// ensureService creates or updates the Service and EndpointSlices of e.
func (r *Reconciler) ensureService(ctx context.Context, e *egressv1.EgressNAT, nodes []corev1.Node, agentReady map[string]agentState) (svcResult, error) {
	want := desiredService(e, r.Namespace)
	res := svcResult{service: r.Namespace + "/" + want.Name}
	var cur corev1.Service
	err := r.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: want.Name}, &cur)
	switch {
	case apierrors.IsNotFound(err):
		rec := map[string]string{}
		want.Annotations = mergeManaged(nil, want.Annotations, annotationManagedAnnotations, rec)
		want.Labels = mergeManaged(nil, want.Labels, annotationManagedLabels, rec)
		want.Labels[LabelManagedBy] = managedByValue
		want.Annotations[AnnotationEgressNAT] = e.Name
		for k, v := range rec {
			want.Annotations[k] = v
		}
		if err := r.Create(ctx, want); err != nil {
			return res, fmt.Errorf("creating Service %s: %w", res.service, err)
		}
		log.FromContext(ctx).Info("created Service", "egressnat", e.Name, "service", res.service)
		cur = *want
	case err != nil:
		return res, err
	case !ownedBy(&cur, e):
		return res, fmt.Errorf("Service %s exists and does not belong to EgressNAT %s", res.service, e.Name)
	case !equality.Semantic.DeepEqual(cur.Spec.LoadBalancerClass, want.Spec.LoadBalancerClass) || !slices.Equal(cur.Spec.IPFamilies, want.Spec.IPFamilies):
		// immutable (loadBalancerClass) or only changeable together with the
		// cluster IPs (ipFamilies): re-create
		if err := r.Delete(ctx, &cur); err != nil && !apierrors.IsNotFound(err) {
			return res, err
		}
		log.FromContext(ctx).Info("re-creating Service (loadBalancerClass or ipFamilies changed)", "egressnat", e.Name, "service", res.service)
		return res, errRequeue
	default:
		upd := cur.DeepCopy()
		rec := map[string]string{annotationManagedAnnotations: cur.Annotations[annotationManagedAnnotations], annotationManagedLabels: cur.Annotations[annotationManagedLabels]}
		upd.Annotations = mergeManaged(cur.Annotations, want.Annotations, annotationManagedAnnotations, rec)
		upd.Labels = mergeManaged(cur.Labels, want.Labels, annotationManagedLabels, rec)
		upd.Labels[LabelManagedBy] = managedByValue
		upd.Annotations[AnnotationEgressNAT] = e.Name
		for k, v := range rec {
			upd.Annotations[k] = v
		}
		upd.Spec.Type = want.Spec.Type
		upd.Spec.ExternalTrafficPolicy = want.Spec.ExternalTrafficPolicy
		upd.Spec.IPFamilyPolicy = want.Spec.IPFamilyPolicy
		upd.Spec.AllocateLoadBalancerNodePorts = want.Spec.AllocateLoadBalancerNodePorts
		upd.Spec.Selector = nil
		if len(upd.Spec.Ports) != 1 || upd.Spec.Ports[0].Name != ServicePortName || upd.Spec.Ports[0].Port != want.Spec.Ports[0].Port ||
			upd.Spec.Ports[0].Protocol != corev1.ProtocolTCP || upd.Spec.Ports[0].TargetPort != want.Spec.Ports[0].TargetPort || upd.Spec.Ports[0].NodePort != 0 {
			upd.Spec.Ports = want.Spec.Ports
		}
		if upd.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
			upd.Spec.HealthCheckNodePort = 0
		}
		if !equality.Semantic.DeepEqual(upd.ObjectMeta.Labels, cur.ObjectMeta.Labels) || !equality.Semantic.DeepEqual(upd.ObjectMeta.Annotations, cur.ObjectMeta.Annotations) ||
			!equality.Semantic.DeepEqual(upd.Spec, cur.Spec) {
			if err := r.Update(ctx, upd); err != nil {
				return res, fmt.Errorf("updating Service %s: %w", res.service, err)
			}
			log.FromContext(ctx).Info("updated Service", "egressnat", e.Name, "service", res.service)
			cur = *upd
		}
	}
	for _, in := range cur.Status.LoadBalancer.Ingress {
		if in.IP != "" {
			res.ingressIPs = append(res.ingressIPs, in.IP)
		}
	}
	sort.Strings(res.ingressIPs)
	steering, err := r.ensureSlices(ctx, e, &cur, nodes, agentReady)
	res.steering = steering
	res.known = err == nil
	return res, err
}

// agentState is what the controller knows about the agent pod of a node.
type agentState struct {
	ready    bool
	steering map[string]bool // AnnotationSteering
}

// eligibleNodes returns the nodes of gatewayNodeSelector, sorted by name, and
// whether each one is ready: node Ready and not being deleted, its agent pod
// Ready and reporting that it steers e (its rules are installed).
func eligibleNodes(e *egressv1.EgressNAT, nodes []corev1.Node, agents map[string]agentState) ([]*corev1.Node, map[string]bool) {
	sel := labels.SelectorFromSet(e.Spec.GatewayNodeSelector)
	var out []*corev1.Node
	ready := map[string]bool{}
	for i := range nodes {
		n := &nodes[i]
		if !sel.Matches(labels.Set(n.Labels)) {
			continue
		}
		out = append(out, n)
		nodeReady := false
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				nodeReady = true
			}
		}
		a := agents[n.Name]
		ready[n.Name] = nodeReady && n.DeletionTimestamp == nil && a.ready && a.steering[e.Name]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, ready
}

func nodeAddr(n *corev1.Node, fam egressv1.Family) (netip.Addr, bool) {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		ip, err := netip.ParseAddr(a.Address)
		if err == nil && egressv1.FamilyOf(ip) == fam && !ip.IsLinkLocalUnicast() {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// ensureSlices maintains one EndpointSlice per family of the Service. It
// returns the nodes with a ready endpoint.
func (r *Reconciler) ensureSlices(ctx context.Context, e *egressv1.EgressNAT, svc *corev1.Service, nodes []corev1.Node, agentReady map[string]agentState) ([]string, error) {
	eligible, ready := eligibleNodes(e, nodes, agentReady)
	port := svc.Spec.Ports[0].Port
	proto := corev1.ProtocolTCP
	pname := ServicePortName
	t := true
	readyNodes := map[string]bool{}
	var errs []error
	for _, fam := range []egressv1.Family{egressv1.FamilyIPv4, egressv1.FamilyIPv6} {
		name := fmt.Sprintf("%s-%s", svc.Name, strings.ToLower(string(fam)))
		famWanted := slices.Contains(svc.Spec.IPFamilies, corev1.IPFamily(fam))
		var cur discoveryv1.EndpointSlice
		err := r.Get(ctx, client.ObjectKey{Namespace: svc.Namespace, Name: name}, &cur)
		if err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
			continue
		}
		exists := err == nil
		if !famWanted {
			if exists {
				if err := r.Delete(ctx, &cur); err != nil && !apierrors.IsNotFound(err) {
					errs = append(errs, err)
				}
			}
			continue
		}
		at := discoveryv1.AddressTypeIPv4
		if fam == egressv1.FamilyIPv6 {
			at = discoveryv1.AddressTypeIPv6
		}
		want := discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: svc.Namespace,
				Labels:          map[string]string{discoveryv1.LabelServiceName: svc.Name, discoveryv1.LabelManagedBy: EndpointSliceManager, LabelManagedBy: managedByValue},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Service", Name: svc.Name, UID: svc.UID, Controller: &t}}},
			AddressType: at,
			Ports:       []discoveryv1.EndpointPort{{Name: &pname, Protocol: &proto, Port: &port}},
			Endpoints:   []discoveryv1.Endpoint{},
		}
		for _, n := range eligible {
			a, ok := nodeAddr(n, fam)
			if !ok {
				continue
			}
			rd := ready[n.Name]
			term := n.DeletionTimestamp != nil
			nn := n.Name
			want.Endpoints = append(want.Endpoints, discoveryv1.Endpoint{Addresses: []string{a.String()}, NodeName: &nn,
				Conditions: discoveryv1.EndpointConditions{Ready: &rd, Serving: &rd, Terminating: &term}})
			if rd {
				readyNodes[n.Name] = true
			}
		}
		switch {
		case !exists:
			if err := r.Create(ctx, &want); err != nil {
				errs = append(errs, fmt.Errorf("creating EndpointSlice %s: %w", name, err))
			}
		case !equality.Semantic.DeepEqual(cur.Endpoints, want.Endpoints) || !equality.Semantic.DeepEqual(cur.Ports, want.Ports) ||
			cur.AddressType != want.AddressType || !equality.Semantic.DeepEqual(cur.Labels, want.Labels) || !equality.Semantic.DeepEqual(cur.OwnerReferences, want.OwnerReferences):
			if cur.AddressType != want.AddressType {
				if err := r.Delete(ctx, &cur); err != nil && !apierrors.IsNotFound(err) {
					errs = append(errs, err)
				}
				errs = append(errs, errRequeue)
				continue
			}
			upd := cur.DeepCopy()
			upd.Labels, upd.OwnerReferences, upd.Ports, upd.Endpoints = want.Labels, want.OwnerReferences, want.Ports, want.Endpoints
			if err := r.Update(ctx, upd); err != nil {
				errs = append(errs, fmt.Errorf("updating EndpointSlice %s: %w", name, err))
			}
		}
	}
	var out []string
	for n := range readyNodes {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(errs) > 0 {
		return out, joinErrs(errs)
	}
	return out, nil
}

// deleteStaleServices deletes the generated Services whose EgressNAT does not
// exist or is not in announce mode Service (any more).
func (r *Reconciler) deleteStaleServices(ctx context.Context, keep map[string]bool) error {
	var l corev1.ServiceList
	if err := r.List(ctx, &l, client.InNamespace(r.Namespace), client.MatchingLabels{LabelManagedBy: managedByValue}); err != nil {
		return err
	}
	var errs []error
	for i := range l.Items {
		s := &l.Items[i]
		if s.Annotations[AnnotationEgressNAT] == "" || keep[s.Name] {
			continue
		}
		if err := r.Delete(ctx, s); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
			continue
		}
		log.FromContext(ctx).Info("deleted Service", "service", r.Namespace+"/"+s.Name, "egressnat", s.Annotations[AnnotationEgressNAT])
	}
	return joinErrs(errs)
}

// agentReadiness maps node name -> readiness and reported steering of the
// berth agent pod on it.
func (r *Reconciler) agentReadiness(ctx context.Context) (map[string]agentState, error) {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(r.Namespace), client.MatchingLabelsSelector{Selector: r.agentSelector()}); err != nil {
		return nil, err
	}
	out := map[string]agentState{}
	for _, p := range pods.Items {
		if p.Spec.NodeName == "" || p.DeletionTimestamp != nil {
			continue
		}
		a := agentState{ready: podIsReady(&p), steering: map[string]bool{}}
		for _, n := range strings.Split(p.Annotations[egressv1.AnnotationSteering], ",") {
			if n != "" {
				a.steering[n] = true
			}
		}
		if old, ok := out[p.Spec.NodeName]; ok && old.ready && !a.ready {
			continue // a terminating/replaced pod of the same node: keep the ready one
		}
		out[p.Spec.NodeName] = a
	}
	return out, nil
}
