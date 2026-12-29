package cloudtrail

import (
	"strings"

	"github.com/nitzama1/osprey/internal/model"
)

// HighRiskEvent is one watched CloudTrail management event and the alert it
// produces.
//
// The list is fixed, and deliberately so: docs/01-mvp-scope.md §2 specifies
// exactly these fifteen events. A configurable watch list would turn an
// alert-only worker into a log-analysis product, and the failure mode of
// "someone added 400 event names" is an alert channel nobody reads.
type HighRiskEvent struct {
	// Name is the CloudTrail eventName.
	Name string
	// Severity ranks the alert. Defense evasion and destructive key operations
	// outrank a policy attachment, because the first two are rarely legitimate
	// and the third routinely is.
	Severity model.Severity
	// Template is the alert line. {actor} is the calling identity; {target} is
	// the object named by TargetFields.
	Template string
	// TargetFields are requestParameters keys tried in order for {target}. The
	// first present, non-empty one wins.
	TargetFields []string
}

// HighRiskEvents is the watch list, in the order docs/01 §2 lists them so the
// two can be compared line by line.
var HighRiskEvents = []HighRiskEvent{
	{
		Name: "PutUserPolicy", Severity: model.SeverityHigh,
		Template:     "Inline policy attached to user {target} by {actor} — review for privilege escalation",
		TargetFields: []string{"userName"},
	},
	{
		Name: "PutRolePolicy", Severity: model.SeverityHigh,
		Template:     "Inline policy attached to role {target} by {actor} — review for privilege escalation",
		TargetFields: []string{"roleName"},
	},
	{
		Name: "AttachUserPolicy", Severity: model.SeverityHigh,
		Template:     "Managed policy {target} attached to a user by {actor}",
		TargetFields: []string{"policyArn"},
	},
	{
		Name: "AttachRolePolicy", Severity: model.SeverityHigh,
		Template:     "Managed policy {target} attached to a role by {actor}",
		TargetFields: []string{"policyArn"},
	},
	{
		Name: "CreateAccessKey", Severity: model.SeverityHigh,
		Template:     "New access key created for {target} by {actor} — verify this was intended",
		TargetFields: []string{"userName"},
	},
	{
		Name: "UpdateAssumeRolePolicy", Severity: model.SeverityCritical,
		Template:     "Trust policy of role {target} changed by {actor} — verify the new principals",
		TargetFields: []string{"roleName"},
	},
	{
		Name: "AuthorizeSecurityGroupIngress", Severity: model.SeverityHigh,
		Template:     "Ingress rule added to {target} by {actor} — check for 0.0.0.0/0",
		TargetFields: []string{"groupId", "groupName"},
	},
	{
		Name: "PutBucketPolicy", Severity: model.SeverityHigh,
		Template:     "Bucket policy on {target} changed by {actor} — check for public grants",
		TargetFields: []string{"bucketName"},
	},
	{
		Name: "DeleteBucketPolicy", Severity: model.SeverityHigh,
		Template:     "Bucket policy on {target} deleted by {actor} — access controls may have loosened",
		TargetFields: []string{"bucketName"},
	},
	{
		Name: "PutBucketAcl", Severity: model.SeverityHigh,
		Template:     "ACL on {target} changed by {actor} — check for public grants",
		TargetFields: []string{"bucketName"},
	},
	{
		Name: "StopLogging", Severity: model.SeverityCritical,
		Template:     "CloudTrail logging stopped on trail {target} by {actor} — possible defense evasion",
		TargetFields: []string{"name"},
	},
	{
		Name: "DeleteTrail", Severity: model.SeverityCritical,
		Template:     "CloudTrail trail {target} deleted by {actor} — possible defense evasion",
		TargetFields: []string{"name"},
	},
	{
		Name: "DisableKey", Severity: model.SeverityHigh,
		Template:     "KMS key {target} disabled by {actor} — dependent data may become unreadable",
		TargetFields: []string{"keyId"},
	},
	{
		Name: "ScheduleKeyDeletion", Severity: model.SeverityCritical,
		Template:     "KMS key {target} scheduled for deletion by {actor} — destructive, verify immediately",
		TargetFields: []string{"keyId"},
	},
	{
		Name: "ModifyDBInstance", Severity: model.SeverityMedium,
		Template:     "RDS instance {target} modified by {actor} — check public accessibility and encryption settings",
		TargetFields: []string{"dBInstanceIdentifier"},
	},
}

// eventsByName indexes the watch list for O(1) lookup during a poll.
var eventsByName = func() map[string]HighRiskEvent {
	m := make(map[string]HighRiskEvent, len(HighRiskEvents))
	for _, e := range HighRiskEvents {
		m[e.Name] = e
	}
	return m
}()

// EventNames lists the watched event names in watch-list order.
func EventNames() []string {
	names := make([]string, len(HighRiskEvents))
	for i, e := range HighRiskEvents {
		names[i] = e.Name
	}
	return names
}

// render fills the alert template. An unknown actor or target is rendered as
// "unknown" rather than left blank: a sentence with a hole in it reads like a
// bug and gets ignored.
func (e HighRiskEvent) render(actor, target string) string {
	if actor == "" {
		actor = "an unknown principal"
	}
	if target == "" {
		target = "an unnamed resource"
	}
	return strings.NewReplacer("{actor}", actor, "{target}", target).Replace(e.Template)
}
