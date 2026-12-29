package respolicy

import (
	"context"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// queueAttributes is the narrow attribute set the collector reads. Asking for
// "All" would pull message counts and redrive policies the graph has no use
// for; naming the four keeps the response small and the intent obvious.
var queueAttributes = []sqstypes.QueueAttributeName{
	sqstypes.QueueAttributeNameQueueArn,
	sqstypes.QueueAttributeNamePolicy,
	sqstypes.QueueAttributeNameKmsMasterKeyId,
	sqstypes.QueueAttributeNameSqsManagedSseEnabled,
}

func (c *Collector) collectSQS(ctx context.Context, g *graph.Graph) {
	if c.SQS == nil {
		return
	}
	urls, err := c.listQueues(ctx)
	if err != nil {
		c.warnf("sqs:ListQueues: %v", err)
		return
	}
	for _, queueURL := range urls {
		if ctx.Err() != nil {
			return
		}
		c.collectQueue(ctx, g, queueURL)
	}
}

func (c *Collector) listQueues(ctx context.Context) ([]string, error) {
	var (
		out   []string
		token *string
	)
	for {
		page, err := c.SQS.ListQueues(ctx, &sqs.ListQueuesInput{NextToken: token})
		if err != nil {
			return out, err
		}
		out = append(out, page.QueueUrls...)
		next := aws.ToString(page.NextToken)
		if next == "" || next == aws.ToString(token) {
			return out, nil
		}
		token = page.NextToken
	}
}

func (c *Collector) collectQueue(ctx context.Context, g *graph.Graph, queueURL string) {
	out, err := c.SQS.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl:       aws.String(queueURL),
		AttributeNames: queueAttributes,
	})
	if err != nil {
		if !absent(err) {
			c.warnf("sqs:GetQueueAttributes(%s): %v", queueURL, err)
		}
		return
	}

	// QueueArn is authoritative when the response carries it; the synthesized
	// form is the fallback for a response that omits it.
	arn := out.Attributes[string(sqstypes.QueueAttributeNameQueueArn)]
	name := queueNameFromURL(queueURL)
	if arn == "" {
		var ok bool
		arn, ok = queueARNFromURL(queueURL, c.Region)
		if !ok {
			c.warnf("sqs:GetQueueAttributes(%s): cannot derive queue ARN from URL", queueURL)
			return
		}
	}
	if name == "" {
		name = arnTail(arn)
	}

	attrs := make(map[string]string, 5)
	attrs["queue_url"] = queueURL
	key := out.Attributes[string(sqstypes.QueueAttributeNameKmsMasterKeyId)]
	managedSSE := out.Attributes[string(sqstypes.QueueAttributeNameSqsManagedSseEnabled)] == "true"
	if key != "" {
		attrs["kms_key"] = key
	}
	attrs["encrypted"] = boolAttr(key != "" || managedSSE)

	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceQueuePolicy,
		raw:      out.Attributes[string(sqstypes.QueueAttributeNamePolicy)],
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeQueue,
		Name:   name,
		Region: c.regionOrDefault(arn),
		Attrs:  attrs,
	})
}

// queueARNFromURL synthesizes a queue ARN from the URL ListQueues returns.
//
// Every SQS endpoint spelling ends in "/<account-id>/<queue-name>", so the last
// two path segments give the account and the name directly. The region comes
// from the host, which appears in one of two layouts:
//
//	https://sqs.<region>.amazonaws.com/<account>/<queue>            current
//	https://<region>.queue.amazonaws.com/<account>/<queue>          legacy
//
// VPC-endpoint and FIPS hosts embed the region in the same "sqs.<region>."
// position, so the current-layout rule covers them too. When the host names no
// region — a custom endpoint, or a test double — the collector's own region is
// used, and a queue with neither is skipped rather than given a malformed ARN.
// The result is:
//
//	arn:<partition>:sqs:<region>:<account>:<queue>
func queueARNFromURL(raw, fallbackRegion string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) < 2 {
		return "", false
	}
	account := segments[len(segments)-2]
	name := segments[len(segments)-1]
	if account == "" || name == "" {
		return "", false
	}

	region := queueRegionFromHost(parsed.Hostname())
	if region == "" {
		region = fallbackRegion
	}
	if region == "" {
		return "", false
	}
	return "arn:" + partitionFor(region) + ":sqs:" + region + ":" + account + ":" + name, true
}

func queueRegionFromHost(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if label == "sqs" && i+1 < len(labels) {
			return labels[i+1]
		}
	}
	// Legacy "<region>.queue.amazonaws.com".
	if len(labels) > 1 && labels[1] == "queue" {
		return labels[0]
	}
	return ""
}

func queueNameFromURL(raw string) string {
	if i := strings.LastIndexByte(raw, '/'); i >= 0 {
		return raw[i+1:]
	}
	return ""
}

// arnTail returns the final colon-separated segment of an ARN, which is the
// resource name for the flat-ARN services (SQS queues, SNS topics).
func arnTail(arn string) string {
	if i := strings.LastIndexByte(arn, ':'); i >= 0 {
		return arn[i+1:]
	}
	return arn
}
