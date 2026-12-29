package cloudtrail

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/nitzama1/osprey/internal/model"
)

var testNow = time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)

// fakeTrail serves canned events per event name and records how it was called.
type fakeTrail struct {
	byName map[string][]types.Event
	err    map[string]error
	calls  []cloudtrail.LookupEventsInput
	// pageOnce serves the first event of a name on page one and the rest on
	// page two, exercising pagination.
	pageOnce map[string]bool
	served   map[string]bool
}

func (f *fakeTrail) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.calls = append(f.calls, *in)

	name := ""
	if len(in.LookupAttributes) == 1 {
		name = aws.ToString(in.LookupAttributes[0].AttributeValue)
	}
	if err := f.err[name]; err != nil {
		return nil, err
	}

	events := f.byName[name]
	if f.pageOnce[name] && len(events) > 1 {
		if f.served == nil {
			f.served = map[string]bool{}
		}
		if !f.served[name] && in.NextToken == nil {
			f.served[name] = true
			return &cloudtrail.LookupEventsOutput{
				Events:    events[:1],
				NextToken: aws.String("page-2"),
			}, nil
		}
		return &cloudtrail.LookupEventsOutput{Events: events[1:]}, nil
	}
	return &cloudtrail.LookupEventsOutput{Events: events}, nil
}

type recordOpts struct {
	id        string
	name      string
	at        time.Time
	actorARN  string
	params    map[string]any
	errorCode string
	region    string
}

func record(t *testing.T, o recordOpts) types.Event {
	t.Helper()

	if o.region == "" {
		o.region = "eu-west-1"
	}
	body := map[string]any{
		"eventName":         o.name,
		"awsRegion":         o.region,
		"userIdentity":      map[string]any{"arn": o.actorARN, "type": "AssumedRole"},
		"requestParameters": o.params,
	}
	if o.errorCode != "" {
		body["errorCode"] = o.errorCode
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	at := o.at
	if at.IsZero() {
		at = testNow.Add(-time.Minute)
	}
	return types.Event{
		EventId:         aws.String(o.id),
		EventName:       aws.String(o.name),
		EventTime:       aws.Time(at),
		EventSource:     aws.String("iam.amazonaws.com"),
		CloudTrailEvent: aws.String(string(raw)),
	}
}

func newPoller(f *fakeTrail) *Poller {
	return &Poller{API: f, Now: func() time.Time { return testNow }}
}

// The watch list is a contract with docs/01 §2: fifteen events, each with an
// alert template. A silently dropped entry is a class of change nobody is told
// about any more.
func TestWatchListMatchesTheSpecification(t *testing.T) {
	t.Parallel()

	want := []string{
		"PutUserPolicy", "PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy",
		"CreateAccessKey", "UpdateAssumeRolePolicy", "AuthorizeSecurityGroupIngress",
		"PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "StopLogging",
		"DeleteTrail", "DisableKey", "ScheduleKeyDeletion", "ModifyDBInstance",
	}
	got := EventNames()
	if len(got) != len(want) {
		t.Fatalf("watch list has %d events, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d = %q, want %q", i, got[i], want[i])
		}
	}

	for _, e := range HighRiskEvents {
		if e.Template == "" || !strings.Contains(e.Template, "{actor}") {
			t.Errorf("%s: template %q must name the actor", e.Name, e.Template)
		}
		if !strings.Contains(e.Template, "{target}") {
			t.Errorf("%s: template %q must name the affected resource", e.Name, e.Template)
		}
		if len(e.TargetFields) == 0 {
			t.Errorf("%s: no request parameter to read the target from", e.Name)
		}
		if e.Severity == model.SeverityUnknown {
			t.Errorf("%s: no severity", e.Name)
		}
	}
}

func TestPollRendersAlerts(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{byName: map[string][]types.Event{
		"StopLogging": {record(t, recordOpts{
			id: "e1", name: "StopLogging", at: testNow.Add(-2 * time.Minute),
			actorARN: "arn:aws:sts::123456789012:assumed-role/Deployer/ci",
			params:   map[string]any{"name": "org-trail"},
		})},
		"CreateAccessKey": {record(t, recordOpts{
			id: "e2", name: "CreateAccessKey", at: testNow.Add(-time.Minute),
			actorARN: "arn:aws:iam::123456789012:user/admin",
			params:   map[string]any{"userName": "backup-svc"},
		})},
	}}

	events, err := newPoller(f).Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(events), events)
	}

	// Oldest first: an operator reads the channel top to bottom.
	if events[0].ID != "e1" || events[1].ID != "e2" {
		t.Errorf("events out of order: %s, %s", events[0].ID, events[1].ID)
	}
	if got := events[0].Message; got != "CloudTrail logging stopped on trail org-trail by arn:aws:sts::123456789012:assumed-role/Deployer/ci — possible defense evasion" {
		t.Errorf("StopLogging message = %q", got)
	}
	if events[0].Severity != model.SeverityCritical {
		t.Errorf("StopLogging severity = %v, want critical", events[0].Severity)
	}
	if got := events[1].Message; !strings.Contains(got, "backup-svc") || !strings.Contains(got, "user/admin") {
		t.Errorf("CreateAccessKey message = %q", got)
	}
	if events[1].Region != "eu-west-1" {
		t.Errorf("region = %q", events[1].Region)
	}

	// One lookup per watched name, each carrying exactly one attribute filter:
	// LookupEvents rejects more than one.
	if len(f.calls) != len(HighRiskEvents) {
		t.Errorf("made %d lookups, want %d", len(f.calls), len(HighRiskEvents))
	}
	for _, call := range f.calls {
		if len(call.LookupAttributes) != 1 {
			t.Fatalf("lookup carried %d attributes, want 1", len(call.LookupAttributes))
		}
	}
}

// The same event turns up in two overlapping windows; the second sighting must
// not alert again.
func TestPollDeduplicates(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{byName: map[string][]types.Event{
		"DeleteTrail": {record(t, recordOpts{
			id: "dup", name: "DeleteTrail", at: testNow.Add(-time.Minute),
			actorARN: "arn:aws:iam::123456789012:user/admin",
			params:   map[string]any{"name": "org-trail"},
		})},
	}}

	p := newPoller(f)
	first, err := p.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 {
		t.Fatalf("first poll returned %d events, want 1", len(first))
	}
	if len(second) != 0 {
		t.Errorf("second poll re-reported %d events", len(second))
	}
}

// A denied call changed nothing. Alerting on it teaches the reader to ignore
// the channel.
func TestPollSkipsDeniedCalls(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{byName: map[string][]types.Event{
		"PutRolePolicy": {record(t, recordOpts{
			id: "denied", name: "PutRolePolicy", errorCode: "AccessDenied",
			actorARN: "arn:aws:iam::123456789012:user/intern",
			params:   map[string]any{"roleName": "Admin"},
		})},
	}}

	events, err := newPoller(f).Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Errorf("a denied call was alerted: %+v", events)
	}
}

func TestPollPaginates(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{
		byName: map[string][]types.Event{
			"PutBucketPolicy": {
				record(t, recordOpts{id: "p1", name: "PutBucketPolicy", params: map[string]any{"bucketName": "one"}}),
				record(t, recordOpts{id: "p2", name: "PutBucketPolicy", params: map[string]any{"bucketName": "two"}}),
			},
		},
		pageOnce: map[string]bool{"PutBucketPolicy": true},
	}

	events, err := newPoller(f).Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events across pages, want 2", len(events))
	}
}

// One throttled lookup must not cost the alerts the other fourteen produced.
func TestPollReportsPartialFailure(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{
		byName: map[string][]types.Event{
			"DisableKey": {record(t, recordOpts{
				id: "k1", name: "DisableKey", params: map[string]any{"keyId": "abcd-1234"},
			})},
		},
		err: map[string]error{"ModifyDBInstance": errors.New("ThrottlingException")},
	}

	events, err := newPoller(f).Poll(context.Background())
	if err == nil {
		t.Fatal("a failed lookup was reported as success")
	}
	if len(events) != 1 {
		t.Errorf("lost the events that did succeed: %+v", events)
	}
	if !strings.Contains(err.Error(), "ModifyDBInstance") {
		t.Errorf("error %q does not name the failing lookup", err)
	}
}

// A missing request parameter must still produce a readable sentence.
func TestRenderFallsBackToReadableText(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{byName: map[string][]types.Event{
		"PutBucketAcl": {{
			EventId:     aws.String("bare"),
			EventName:   aws.String("PutBucketAcl"),
			EventTime:   aws.Time(testNow.Add(-time.Minute)),
			EventSource: aws.String("s3.amazonaws.com"),
		}},
	}}

	events, err := newPoller(f).Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	msg := events[0].Message
	if strings.Contains(msg, "{") || strings.Contains(msg, "  ") {
		t.Errorf("message has an unfilled hole: %q", msg)
	}
	if !strings.Contains(msg, "s3.amazonaws.com") || !strings.Contains(msg, "unknown principal") {
		t.Errorf("message = %q, want the source and an explicit unknown actor", msg)
	}
}

// The window has to advance even when nothing matched, or a quiet account
// re-reads the same span forever and the lookback grows without bound.
func TestPollAdvancesTheWindow(t *testing.T) {
	t.Parallel()

	f := &fakeTrail{}
	p := newPoller(f)
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	firstStart := aws.ToTime(f.calls[0].StartTime)

	later := testNow.Add(5 * time.Minute)
	p.Now = func() time.Time { return later }
	f.calls = nil
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	secondStart := aws.ToTime(f.calls[0].StartTime)

	if !secondStart.After(firstStart) {
		t.Errorf("second poll started at %s, not after the first at %s", secondStart, firstStart)
	}
	if !secondStart.Equal(testNow) {
		t.Errorf("second poll started at %s, want the previous poll's end %s", secondStart, testNow)
	}
}
