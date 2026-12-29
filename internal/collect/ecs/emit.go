package ecs

import (
	"strconv"
	"strings"

	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// taskDefView is the folded reading of one task definition: what the service
// that runs it needs to mirror, plus the identities its containers hold.
type taskDefView struct {
	arn         string
	networkMode string
	taskRole    string
	execRole    string
	// image is the primary container's reference; images is every distinct
	// reference the revision names, in container order.
	image  string
	images []string
}

// emitCluster adds the cluster node. A cluster holds no identity and carries no
// traffic, so it produces no edges: it is the namespace its services report,
// plus the observability posture of that namespace.
func (c *Collector) emitCluster(g *graph.Graph, cl ecstypes.Cluster) {
	arn := deref(cl.ClusterArn)
	if arn == "" {
		return
	}
	attrs := map[string]string{
		"active_services":                strconv.Itoa(int(cl.ActiveServicesCount)),
		"running_tasks":                  strconv.Itoa(int(cl.RunningTasksCount)),
		"registered_container_instances": strconv.Itoa(int(cl.RegisteredContainerInstancesCount)),
	}
	if v := deref(cl.Status); v != "" {
		attrs["status"] = v
	}
	for _, s := range cl.Settings {
		if s.Name == ecstypes.ClusterSettingNameContainerInsights {
			attrs["container_insights"] = deref(s.Value)
		}
	}
	if len(cl.CapacityProviders) > 0 {
		attrs["capacity_providers"] = strings.Join(cl.CapacityProviders, ",")
	}

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeCluster,
		Name:   deref(cl.ClusterName),
		Region: c.regionOf(arn),
		Attrs:  attrs,
	})
}

// emitTaskDefinition adds the task definition node — the one place in the graph
// that knows which container image a workload runs — and the can-assume edges
// to the identities its containers hold.
func (c *Collector) emitTaskDefinition(g *graph.Graph, td ecstypes.TaskDefinition, running int) *taskDefView {
	arn := deref(td.TaskDefinitionArn)
	if arn == "" {
		return nil
	}
	primary, images := containerImages(td.ContainerDefinitions)
	view := &taskDefView{
		arn:         arn,
		networkMode: string(td.NetworkMode),
		taskRole:    deref(td.TaskRoleArn),
		execRole:    deref(td.ExecutionRoleArn),
		image:       primary,
		images:      images,
	}

	attrs := map[string]string{
		"revision":        strconv.Itoa(int(td.Revision)),
		"container_count": strconv.Itoa(len(td.ContainerDefinitions)),
		"running_tasks":   strconv.Itoa(running),
	}
	if v := deref(td.Family); v != "" {
		attrs["family"] = v
	}
	if td.NetworkMode != "" {
		attrs["network_mode"] = string(td.NetworkMode)
	}
	if td.Status != "" {
		attrs["status"] = string(td.Status)
	}
	if len(td.RequiresCompatibilities) > 0 {
		attrs["requires_compatibilities"] = joinCompatibilities(td.RequiresCompatibilities)
	}
	if view.taskRole != "" {
		attrs["task_role_arn"] = view.taskRole
	}
	if view.execRole != "" {
		attrs["execution_role_arn"] = view.execRole
	}
	stampImages(attrs, primary, images)
	stampContainerPosture(attrs, td.ContainerDefinitions)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeTaskDefinition,
		Name:   taskDefinitionName(td, arn),
		Region: c.regionOf(arn),
		Attrs:  attrs,
	})

	c.emitRoleEdges(g, arn, view, sourceTaskDefinition, nil)
	return view
}

// emitService adds the service node and the identity edges it inherits from the
// task definition it runs.
//
// The cluster and the task definition are recorded as attrs rather than edges:
// containment and configuration are not the network path that exposes means,
// and the load balancers are recorded as a fact for the exposure slice to
// correlate rather than an internet claim this collector is not entitled to
// make.
func (c *Collector) emitService(g *graph.Graph, svc ecstypes.Service, defs map[string]*taskDefView) {
	arn := deref(svc.ServiceArn)
	if arn == "" {
		return
	}
	defARN := deref(svc.TaskDefinition)
	view := defs[defARN]

	attrs := map[string]string{
		"desired_count":   strconv.Itoa(int(svc.DesiredCount)),
		"running_count":   strconv.Itoa(int(svc.RunningCount)),
		"pending_count":   strconv.Itoa(int(svc.PendingCount)),
		"execute_command": strconv.FormatBool(svc.EnableExecuteCommand),
	}
	if v := deref(svc.ClusterArn); v != "" {
		attrs["cluster"] = v
	}
	if defARN != "" {
		attrs["task_definition"] = defARN
	}
	if v := deref(svc.Status); v != "" {
		attrs["status"] = v
	}
	if svc.LaunchType != "" {
		attrs["launch_type"] = string(svc.LaunchType)
	} else if providers := capacityProviders(svc.CapacityProviderStrategy); providers != "" {
		// A service on a capacity provider strategy reports no launch type at
		// all; naming the providers keeps the field answerable instead of absent.
		attrs["launch_type"] = "CAPACITY_PROVIDER"
		attrs["capacity_providers"] = providers
	}
	if svc.SchedulingStrategy != "" {
		attrs["scheduling_strategy"] = string(svc.SchedulingStrategy)
	}
	// The scheduler's own role, used to register targets with a load balancer.
	// It is not an identity the workload can reach, so it gets no edge.
	if v := deref(svc.RoleArn); v != "" {
		attrs["service_role_arn"] = v
	}
	stampNetworkConfiguration(attrs, svc.NetworkConfiguration)
	if lbs := loadBalancerTargets(svc.LoadBalancers); len(lbs) > 0 {
		attrs["load_balancers"] = strings.Join(lbs, ",")
	}
	if view != nil {
		if view.networkMode != "" {
			attrs["network_mode"] = view.networkMode
		}
		stampImages(attrs, view.image, view.images)
	}

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeService,
		Name:   deref(svc.ServiceName),
		Region: c.regionOf(arn),
		Attrs:  attrs,
	})

	if view != nil {
		c.emitRoleEdges(g, arn, view, sourceService, map[string]string{"task_definition": view.arn})
	}
}

// emitRoleEdges writes the can-assume edges from a workload node to the roles
// its task definition names. The role_type attr is what lets a rule or a report
// tell the credentials the container holds from the ones only the agent uses.
func (c *Collector) emitRoleEdges(g *graph.Graph, from string, view *taskDefView, source string, extra map[string]string) {
	for _, role := range [...]struct{ arn, kind string }{
		{view.taskRole, roleTypeTask},
		{view.execRole, roleTypeExecution},
	} {
		if role.arn == "" {
			continue
		}
		attrs := map[string]string{"source": source, "role_type": role.kind}
		for k, v := range extra {
			attrs[k] = v
		}
		g.AddEdge(graph.Edge{
			From:  from,
			To:    role.arn,
			Kind:  graph.EdgeCanAssume,
			Attrs: attrs,
		})
	}
}

// containerImages returns the primary image reference and every distinct
// reference the revision names, in container-definition order.
//
// The value is the reference verbatim, exactly as it appears in the task
// definition, because that is what a scanner reports it as and the rule engine
// joins the two by string. Rewriting it — expanding a tag, resolving a digest,
// normalizing a registry host — would silently break every image join.
//
// The primary is the first essential container's image. Essential defaults to
// true when the field is absent, so for the ordinary single-container revision
// this is simply "the image". For a task with sidecars it is the workload
// rather than the log router that happens to be listed first, and no reference
// is lost either way: the full set lives in the images attr.
func containerImages(defs []ecstypes.ContainerDefinition) (primary string, all []string) {
	fallback := ""
	for _, cd := range defs {
		img := deref(cd.Image)
		if img == "" {
			continue
		}
		all = appendUnique(all, img)
		if fallback == "" {
			fallback = img
		}
		if primary == "" && (cd.Essential == nil || *cd.Essential) {
			primary = img
		}
	}
	if primary == "" {
		primary = fallback
	}
	return primary, all
}

// stampImages records the image join keys. image is the reference a rule joins
// on; images carries the full set so a multi-container revision loses nothing;
// image_count is how many distinct references images holds, so a reader knows
// whether image told the whole story without parsing it.
func stampImages(attrs map[string]string, primary string, all []string) {
	if primary == "" {
		return
	}
	attrs["image"] = primary
	attrs["images"] = strings.Join(all, ",")
	attrs["image_count"] = strconv.Itoa(len(all))
}

// stampContainerPosture folds the per-container security flags into the two
// task-level facts a rule can act on.
//
// They aggregate in opposite directions, and both directions are the honest
// one. A single privileged container owns the host, so privileged is true when
// any container asks for it. A read-only root filesystem only constrains an
// attacker if every container has one, so it is true only when they all do.
//
// Both are stamped explicitly, because a rule cannot distinguish an absent attr
// from a false one (internal/rules, "Collector conventions").
func stampContainerPosture(attrs map[string]string, defs []ecstypes.ContainerDefinition) {
	if len(defs) == 0 {
		return
	}
	privileged := false
	readonly := true
	for _, cd := range defs {
		if cd.Privileged != nil && *cd.Privileged {
			privileged = true
		}
		if cd.ReadonlyRootFilesystem == nil || !*cd.ReadonlyRootFilesystem {
			readonly = false
		}
	}
	attrs["privileged"] = strconv.FormatBool(privileged)
	attrs["readonly_root_filesystem"] = strconv.FormatBool(readonly)
}

// stampNetworkConfiguration records the awsvpc placement of a service.
//
// public_ip is a fact about the ENI the tasks get, not a claim about
// reachability: a task with a public address in a subnet with no internet
// gateway route, or behind a security group that admits nothing, is not
// exposed. The exposure collector owns that verdict; this is the input it and a
// human reader need.
func stampNetworkConfiguration(attrs map[string]string, cfg *ecstypes.NetworkConfiguration) {
	if cfg == nil || cfg.AwsvpcConfiguration == nil {
		return
	}
	vpc := cfg.AwsvpcConfiguration
	attrs["public_ip"] = strconv.FormatBool(vpc.AssignPublicIp == ecstypes.AssignPublicIpEnabled)
	if len(vpc.Subnets) > 0 {
		attrs["subnets"] = strings.Join(vpc.Subnets, ",")
	}
	if len(vpc.SecurityGroups) > 0 {
		attrs["security_groups"] = strings.Join(vpc.SecurityGroups, ",")
	}
}

// loadBalancerTargets names the balancers in front of a service, preferring the
// target group ARN because that is the identifier the exposure collector's
// nodes and edges are keyed by. A classic-balancer service reports only a name,
// which is still enough to correlate.
func loadBalancerTargets(lbs []ecstypes.LoadBalancer) []string {
	var out []string
	for _, lb := range lbs {
		if v := deref(lb.TargetGroupArn); v != "" {
			out = appendUnique(out, v)
			continue
		}
		if v := deref(lb.LoadBalancerName); v != "" {
			out = appendUnique(out, v)
		}
	}
	return out
}

func capacityProviders(strategy []ecstypes.CapacityProviderStrategyItem) string {
	var names []string
	for _, item := range strategy {
		if v := deref(item.CapacityProvider); v != "" {
			names = appendUnique(names, v)
		}
	}
	return strings.Join(names, ",")
}

func joinCompatibilities(list []ecstypes.Compatibility) string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, string(v))
	}
	return strings.Join(out, ",")
}

// taskDefinitionName renders the family:revision label AWS itself uses, falling
// back to the ARN's trailing segment when the family is missing.
func taskDefinitionName(td ecstypes.TaskDefinition, arn string) string {
	if family := deref(td.Family); family != "" {
		return family + ":" + strconv.Itoa(int(td.Revision))
	}
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

// regionOf reads the region out of an ARN, falling back to the configured one.
func (c *Collector) regionOf(arn string) string {
	parts := strings.SplitN(arn, ":", 5)
	if len(parts) >= 4 && parts[3] != "" {
		return parts[3]
	}
	return c.Region
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// appendUnique appends v when it is non-empty and not already present. The
// lists it builds are short — containers in a task, balancers on a service — so
// the linear scan is cheaper than the map it would replace, and it preserves
// API order, which keeps the emitted attrs deterministic.
func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// dedupe removes repeats while preserving first-seen order.
func dedupe(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := list[:0]
	for _, v := range list {
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// summarize renders a describe batch for a warning message: the identifiers
// when there are few, a count when the batch is large enough that printing it
// would bury the error.
func summarize(batch []string) string {
	const inline = 3
	if len(batch) <= inline {
		return strings.Join(batch, ",")
	}
	return strings.Join(batch[:inline], ",") + ",+" + strconv.Itoa(len(batch)-inline) + " more"
}
