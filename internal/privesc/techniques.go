package privesc

import (
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/policy"
)

// IAM actions that turn an ordinary grant into an escalation primitive. Named
// individually so the compiler catches typos at the call sites and so the set
// reads as documentation of what each technique needs.
const (
	actionPassRole            = "iam:PassRole"
	actionRunInstances        = "ec2:RunInstances"
	actionCreateFunction      = "lambda:CreateFunction"
	actionInvokeFunction      = "lambda:InvokeFunction"
	actionCreatePolicyVersion = "iam:CreatePolicyVersion"
	actionSetDefaultVersion   = "iam:SetDefaultPolicyVersion"
	actionAttachUserPolicy    = "iam:AttachUserPolicy"
	actionAttachRolePolicy    = "iam:AttachRolePolicy"
	actionAttachGroupPolicy   = "iam:AttachGroupPolicy"
	actionAssumeRole          = "sts:AssumeRole"
)

// Action sets a technique requires. A principal may satisfy them from separate
// statements, which is how real-world policies are written, so these are
// matched against the union of the principal's grants.
var (
	requiredEC2    = []string{actionPassRole, actionRunInstances}
	requiredLambda = []string{actionPassRole, actionCreateFunction}
	policyVersions = []string{actionCreatePolicyVersion, actionSetDefaultVersion}
)

// escalationActions is the union used for privilege ranking: holding any of
// them means the principal can plausibly grow its own permissions.
var escalationActions = [...]string{
	actionPassRole,
	actionCreatePolicyVersion,
	actionSetDefaultVersion,
	actionAttachUserPolicy,
	actionAttachRolePolicy,
	actionAttachGroupPolicy,
}

// Privilege ranks, ordered. Used only to answer "is the role at the end of an
// assume-role chain more powerful than where the chain started?".
const (
	rankNone = iota
	rankGrants
	rankEscalation
	rankAdmin
)

type detector struct {
	g       *graph.Graph
	ranks   map[string]int
	actions map[string][]string
}

// actionSet returns the union of every action pattern the principal holds,
// cached: each technique interrogates the same principal.
func (d *detector) actionSet(id string) []string {
	if a, ok := d.actions[id]; ok {
		return a
	}
	var union []string
	for e := range d.g.OutKind(id, graph.EdgeGrants) {
		union = append(union, e.Actions...)
	}
	d.actions[id] = union
	return union
}

// rank scores a principal by the strongest grant it holds. Results are cached
// because chain detection asks about the same roles repeatedly.
func (d *detector) rank(id string) int {
	if r, ok := d.ranks[id]; ok {
		return r
	}
	r := rankNone
	for e := range d.g.OutKind(id, graph.EdgeGrants) {
		if len(e.Actions) == 0 {
			continue
		}
		if r < rankGrants {
			r = rankGrants
		}
		if r < rankEscalation && anyEscalationAction(e.Actions) {
			r = rankEscalation
		}
		if isWildcard(e.To) && hasWildcardAction(e.Actions) {
			r = rankAdmin
			break
		}
	}
	d.ranks[id] = r
	return r
}

func anyEscalationAction(patterns []string) bool {
	for _, want := range escalationActions {
		if policy.MatchAny(patterns, want) {
			return true
		}
	}
	return false
}

func hasWildcardAction(patterns []string) bool {
	for _, p := range patterns {
		if policy.IsWildcard(p) {
			return true
		}
	}
	return false
}

func isWildcard(id string) bool { return policy.IsWildcard(id) }

// grantOn returns the first grants edge from id whose action patterns cover
// want. Insertion order makes the choice deterministic.
func (d *detector) grantOn(id, want string) graph.Edge {
	for e := range d.g.OutKind(id, graph.EdgeGrants) {
		if policy.MatchAny(e.Actions, want) {
			return e
		}
	}
	return graph.Edge{}
}

// isRoleTarget reports whether a grant's resource element can name an IAM
// principal worth passing or re-permissioning: either a declared principal
// node, or the wildcard resource, which covers every role in the account.
func (d *detector) isRoleTarget(id string) bool {
	if isWildcard(id) {
		return true
	}
	n, ok := d.g.Node(id)
	return ok && n.Kind == graph.NodePrincipal
}

// isPolicyTarget reports whether a grant's resource element can name a managed
// policy whose versions the principal could rewrite.
func (d *detector) isPolicyTarget(id string) bool {
	if isWildcard(id) {
		return true
	}
	n, ok := d.g.Node(id)
	return ok && n.Kind == graph.NodePolicy
}

// passRoleTechniques covers the two compute-service variants of one idea: a
// principal that may hand an existing role to a service it can also create
// workloads in inherits that role's permissions.
func (d *detector) passRoleTechniques(id string, out []Path) []Path {
	held := d.actionSet(id)
	canRun := policy.MatchAll(held, requiredEC2)
	canCreate := policy.MatchAll(held, requiredLambda)
	if !canRun && !canCreate {
		return out
	}
	canInvoke := policy.MatchAny(held, actionInvokeFunction)

	for pass := range d.g.OutKind(id, graph.EdgeGrants) {
		// The passed role must be a role, and passing yourself your own
		// role gains nothing.
		if pass.To == id || !policy.MatchAny(pass.Actions, actionPassRole) || !d.isRoleTarget(pass.To) {
			continue
		}
		passStep := Step{
			From:    id,
			To:      pass.To,
			Via:     graph.EdgeGrants,
			Actions: []string{actionPassRole},
			Note:    "principal may hand this role to an AWS service",
		}
		if canRun {
			out = append(out, Path{
				TechniqueID: TechniqueEC2PassRole,
				Technique:   "iam:PassRole with ec2:RunInstances",
				Severity:    model.SeverityCritical,
				Principal:   id,
				Target:      pass.To,
				Steps: []Step{passStep, {
					From:    id,
					To:      d.grantOn(id, actionRunInstances).To,
					Via:     graph.EdgeGrants,
					Actions: []string{actionRunInstances},
					Note:    "launch an instance with the passed role as its instance profile and read credentials from the instance metadata service",
				}},
			})
		}
		if canCreate {
			// Without invoke rights the attacker still needs a trigger —
			// an event source, or someone else calling the function — so
			// the path is real but not immediately self-serviceable.
			severity := model.SeverityHigh
			actions := []string{actionCreateFunction}
			note := "create a function with the passed role, then wait for or arrange an invocation"
			if canInvoke {
				severity = model.SeverityCritical
				actions = []string{actionCreateFunction, actionInvokeFunction}
				note = "create a function with the passed role and invoke it directly"
			}
			out = append(out, Path{
				TechniqueID: TechniqueLambdaPassRole,
				Technique:   "iam:PassRole with lambda:CreateFunction",
				Severity:    severity,
				Principal:   id,
				Target:      pass.To,
				Steps: []Step{passStep, {
					From:    id,
					To:      d.grantOn(id, actionCreateFunction).To,
					Via:     graph.EdgeGrants,
					Actions: actions,
					Note:    note,
				}},
			})
		}
	}
	return out
}

// policyVersion covers rewriting a managed policy the principal is subject to.
// CreatePolicyVersion accepts SetAsDefault, so it is sufficient alone;
// SetDefaultPolicyVersion alone only helps when a more permissive version is
// still stored, which is common but not guaranteed.
func (d *detector) policyVersion(id string, out []Path) []Path {
	for e := range d.g.OutKind(id, graph.EdgeGrants) {
		if !d.isPolicyTarget(e.To) {
			continue
		}
		canCreate := policy.MatchAny(e.Actions, actionCreatePolicyVersion)
		canSetDefault := policy.MatchAny(e.Actions, actionSetDefaultVersion)
		if !canCreate && !canSetDefault {
			continue
		}

		severity := model.SeverityHigh
		note := "roll the policy back to a stored version that grants more than the current default"
		switch {
		case policy.MatchAll(e.Actions, policyVersions):
			severity = model.SeverityCritical
			note = "publish a new policy version and promote it to default, granting the principal any permission"
		case canCreate:
			severity = model.SeverityCritical
			note = "publish a new policy version with SetAsDefault, granting the principal any permission"
		}

		actions := make([]string, 0, len(policyVersions))
		if canCreate {
			actions = append(actions, actionCreatePolicyVersion)
		}
		if canSetDefault {
			actions = append(actions, actionSetDefaultVersion)
		}
		out = append(out, Path{
			TechniqueID: TechniquePolicyVersion,
			Technique:   "IAM managed policy version manipulation",
			Severity:    severity,
			Principal:   id,
			Target:      e.To,
			Steps: []Step{{
				From:    id,
				To:      e.To,
				Via:     graph.EdgeGrants,
				Actions: actions,
				Note:    note,
			}},
		})
	}
	return out
}

// attachPolicy covers attaching an existing over-permissive managed policy —
// AdministratorAccess always exists — to a principal the attacker controls.
func (d *detector) attachPolicy(id string, out []Path) []Path {
	variants := [...]struct {
		action string
		note   string
	}{
		{actionAttachUserPolicy, "attach AdministratorAccess to a user the attacker controls"},
		{actionAttachRolePolicy, "attach AdministratorAccess to a role the attacker can assume"},
		{actionAttachGroupPolicy, "attach AdministratorAccess to a group the attacker belongs to"},
	}
	for e := range d.g.OutKind(id, graph.EdgeGrants) {
		if !d.isRoleTarget(e.To) {
			continue
		}
		actions := make([]string, 0, len(variants))
		note := ""
		for _, v := range variants {
			if policy.MatchAny(e.Actions, v.action) {
				actions = append(actions, v.action)
				if note == "" {
					note = v.note
				}
			}
		}
		if len(actions) == 0 {
			continue
		}
		out = append(out, Path{
			TechniqueID: TechniqueAttachPolicy,
			Technique:   "IAM managed policy attachment",
			Severity:    model.SeverityCritical,
			Principal:   id,
			Target:      e.To,
			Steps: []Step{{
				From:    id,
				To:      e.To,
				Via:     graph.EdgeGrants,
				Actions: actions,
				Note:    note,
			}},
		})
	}
	return out
}

type hop struct {
	id     string
	parent int
	depth  int
	edge   graph.Edge
}

// assumeChains walks can-assume edges breadth-first and reports every role
// reachable within MaxChainDepth hops that outranks the origin.
//
// Breadth-first with a per-origin visited set buys three properties at once:
// cycles terminate, each target is reported once, and the reported route is a
// shortest one — the route a report should show.
func (d *detector) assumeChains(origin string, out []Path) []Path {
	originRank := d.rank(origin)
	if originRank == rankAdmin {
		// Nothing in the account outranks an existing admin.
		return out
	}

	frontier := []hop{{id: origin, parent: -1}}
	seen := map[string]struct{}{origin: {}}

	// Classic loop: the frontier grows while it is being walked, so the
	// bound must be re-evaluated each iteration.
	for i := 0; i < len(frontier); i++ {
		cur := frontier[i]
		if cur.depth == MaxChainDepth {
			continue
		}
		for e := range d.g.OutKind(cur.id, graph.EdgeCanAssume) {
			if _, ok := seen[e.To]; ok {
				continue
			}
			seen[e.To] = struct{}{}
			frontier = append(frontier, hop{id: e.To, parent: i, depth: cur.depth + 1, edge: e})
		}
	}

	for i := 1; i < len(frontier); i++ {
		targetRank := d.rank(frontier[i].id)
		if targetRank <= originRank {
			continue
		}
		severity := model.SeverityMedium
		switch targetRank {
		case rankAdmin:
			severity = model.SeverityCritical
		case rankEscalation:
			severity = model.SeverityHigh
		}
		out = append(out, Path{
			TechniqueID: TechniqueAssumeChain,
			Technique:   "sts:AssumeRole chain to a higher-privilege role",
			Severity:    severity,
			Principal:   origin,
			Target:      frontier[i].id,
			Steps:       chainSteps(frontier, i),
		})
	}
	return out
}

// chainSteps rebuilds the route to frontier[i] by walking parent links back to
// the origin, filling the step slice from the tail so no reversal is needed.
func chainSteps(frontier []hop, i int) []Step {
	steps := make([]Step, frontier[i].depth)
	idx := i
	for h := len(steps) - 1; h >= 0; h-- {
		node := frontier[idx]
		actions := node.edge.Actions
		if len(actions) == 0 {
			actions = []string{actionAssumeRole}
		}
		steps[h] = Step{
			From:    frontier[node.parent].id,
			To:      node.id,
			Via:     graph.EdgeCanAssume,
			Actions: actions,
			Note:    "trust policy allows the caller to assume this role",
		}
		idx = node.parent
	}
	return steps
}
