// Package cloudtrail polls the management event history for the fixed set of
// high-risk API calls the K8s worker alerts on (docs/01-mvp-scope.md §2).
//
// It reads `cloudtrail:LookupEvents` and nothing else: no trail is created, no
// bucket is read, no event is written back. The poller is stateless apart from
// a high-water mark in memory, so a restarted worker re-reads the lookback
// window rather than losing events, and de-duplicates by event id.
package cloudtrail

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/nitzama1/osprey/internal/model"
)

// Defaults for the poll window.
const (
	// DefaultLookback is how far the first poll reaches back. CloudTrail
	// surfaces an event a few minutes after the API call, so a worker that only
	// ever looked at "since last poll" would miss events written during its own
	// startup.
	DefaultLookback = 30 * time.Minute
	// maxPages bounds one poll. A burst of thousands of matching events is
	// itself the alert; paginating through all of them would be the worker's
	// whole cycle.
	maxPages = 5
	// seenTTL is how long an already-alerted event id is remembered. It must
	// exceed CloudTrail's delivery lag plus one poll interval, or a late event
	// would alert twice.
	seenTTL = 2 * time.Hour
)

// LookupEventsAPI is the one CloudTrail call osprey makes.
type LookupEventsAPI interface {
	LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error)
}

// Event is one high-risk API call, rendered for an operator.
type Event struct {
	ID       string
	Name     string
	Time     time.Time
	Actor    string
	Target   string
	Region   string
	Severity model.Severity
	// Message is the rendered alert line from the watch list.
	Message string
}

// Poller reads the high-risk event window. It is not safe for concurrent use:
// one worker owns one poller.
type Poller struct {
	API LookupEventsAPI
	// Lookback is the first poll's window; zero uses DefaultLookback.
	Lookback time.Duration
	// Now is the clock, injected for tests. Nil uses time.Now.
	Now func() time.Time

	// seen maps an event id to when it was first reported, so an event that
	// appears in two overlapping windows alerts once.
	seen map[string]time.Time
	// watermark is the newest event time already reported.
	watermark time.Time
}

// Poll returns the high-risk events that appeared since the last call, oldest
// first. A per-event-name lookup failure is returned alongside the events that
// did succeed: losing every alert because one API call was throttled would be
// worse than reporting a gap.
func (p *Poller) Poll(ctx context.Context) ([]Event, error) {
	now := p.now()
	start := p.watermark
	if start.IsZero() {
		lookback := p.Lookback
		if lookback <= 0 {
			lookback = DefaultLookback
		}
		start = now.Add(-lookback)
	}

	if p.seen == nil {
		p.seen = make(map[string]time.Time, 64)
	}
	p.expire(now)

	var (
		events []Event
		errs   []error
	)
	// One lookup per event name: LookupEvents accepts a single attribute
	// filter, and filtering client-side would mean paging the account's entire
	// management history every five minutes.
	for _, watched := range HighRiskEvents {
		found, err := p.lookup(ctx, watched, start, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", watched.Name, err))
			continue
		}
		events = append(events, found...)
	}

	sort.Slice(events, func(i, j int) bool {
		if events[i].Time.Equal(events[j].Time) {
			return events[i].ID < events[j].ID
		}
		return events[i].Time.Before(events[j].Time)
	})
	for _, e := range events {
		p.seen[e.ID] = now
		if e.Time.After(p.watermark) {
			p.watermark = e.Time
		}
	}
	// The window always advances, even when nothing matched, so a quiet account
	// does not re-scan the same span forever.
	if now.After(p.watermark) {
		p.watermark = now
	}

	if len(errs) > 0 {
		return events, fmt.Errorf("cloudtrail: %d of %d lookups failed: %w",
			len(errs), len(HighRiskEvents), errs[0])
	}
	return events, nil
}

func (p *Poller) lookup(ctx context.Context, watched HighRiskEvent, start, end time.Time) ([]Event, error) {
	in := &cloudtrail.LookupEventsInput{
		StartTime: aws.Time(start),
		EndTime:   aws.Time(end),
		LookupAttributes: []types.LookupAttribute{{
			AttributeKey:   types.LookupAttributeKeyEventName,
			AttributeValue: aws.String(watched.Name),
		}},
	}

	var out []Event
	for page := 0; page < maxPages; page++ {
		resp, err := p.API.LookupEvents(ctx, in)
		if err != nil {
			return out, err
		}
		for i := range resp.Events {
			ev, ok := p.convert(watched, &resp.Events[i])
			if ok {
				out = append(out, ev)
			}
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			break
		}
		in.NextToken = resp.NextToken
	}
	return out, nil
}

// convert turns a CloudTrail event into an alert, or reports false when it
// should be skipped: already alerted, or read-only noise CloudTrail matched on
// name alone.
func (p *Poller) convert(watched HighRiskEvent, raw *types.Event) (Event, bool) {
	id := aws.ToString(raw.EventId)
	if id == "" {
		return Event{}, false
	}
	if _, ok := p.seen[id]; ok {
		return Event{}, false
	}

	ev := Event{
		ID:       id,
		Name:     watched.Name,
		Actor:    aws.ToString(raw.Username),
		Severity: watched.Severity,
	}
	if raw.EventTime != nil {
		ev.Time = raw.EventTime.UTC()
	}

	// CloudTrailEvent is the full JSON record. The username field above is
	// often empty for role sessions, and the request parameters are the only
	// place the affected resource is named, so both come from here when
	// present.
	if raw.CloudTrailEvent != nil {
		var record struct {
			ErrorCode    string `json:"errorCode"`
			AWSRegion    string `json:"awsRegion"`
			UserIdentity struct {
				ARN        string   `json:"arn"`
				UserName   string   `json:"userName"`
				Type       string   `json:"type"`
				InvokedBy  string   `json:"invokedBy"`
				SessionCtx struct{} `json:"sessionContext"`
			} `json:"userIdentity"`
			RequestParameters map[string]json.RawMessage `json:"requestParameters"`
		}
		if err := json.Unmarshal([]byte(*raw.CloudTrailEvent), &record); err == nil {
			// A denied call is not a change. Alerting on it would train the
			// reader to ignore the channel.
			if record.ErrorCode != "" {
				return Event{}, false
			}
			ev.Region = record.AWSRegion
			if ev.Actor == "" {
				ev.Actor = firstNonEmpty(record.UserIdentity.ARN,
					record.UserIdentity.UserName, record.UserIdentity.InvokedBy)
			}
			ev.Target = pickTarget(record.RequestParameters, watched.TargetFields)
		}
	}

	if ev.Target == "" {
		ev.Target = aws.ToString(raw.EventSource)
		for _, r := range raw.Resources {
			if name := aws.ToString(r.ResourceName); name != "" {
				ev.Target = name
				break
			}
		}
	}
	ev.Message = watched.render(ev.Actor, ev.Target)
	return ev, true
}

// pickTarget returns the first named request parameter that carries a value.
// Values are decoded as JSON strings when possible so a numeric or quoted
// identifier reads naturally in the alert.
func pickTarget(params map[string]json.RawMessage, fields []string) string {
	for _, field := range fields {
		raw, ok := params[field]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if s != "" {
				return s
			}
			continue
		}
		if trimmed := string(raw); trimmed != "" && trimmed != "null" {
			return trimmed
		}
	}
	return ""
}

// expire drops de-duplication entries older than seenTTL so a long-lived worker
// does not accumulate every event id it has ever seen.
func (p *Poller) expire(now time.Time) {
	for id, at := range p.seen {
		if now.Sub(at) > seenTTL {
			delete(p.seen, id)
		}
	}
}

func (p *Poller) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
