package respolicy

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// SNS returns topic attributes as a flat string map; these are the keys the
// collector reads.
const (
	snsAttrPolicy      = "Policy"
	snsAttrKMSKey      = "KmsMasterKeyId"
	snsAttrDisplayName = "DisplayName"
)

func (c *Collector) collectSNS(ctx context.Context, g *graph.Graph) {
	if c.SNS == nil {
		return
	}
	topics, err := c.listTopics(ctx)
	if err != nil {
		c.warnf("sns:ListTopics: %v", err)
		return
	}
	for i := range topics {
		if ctx.Err() != nil {
			return
		}
		c.collectTopic(ctx, g, aws.ToString(topics[i].TopicArn))
	}
}

func (c *Collector) listTopics(ctx context.Context) ([]snstypes.Topic, error) {
	var (
		out   []snstypes.Topic
		token *string
	)
	for {
		page, err := c.SNS.ListTopics(ctx, &sns.ListTopicsInput{NextToken: token})
		if err != nil {
			return out, err
		}
		out = append(out, page.Topics...)
		next := aws.ToString(page.NextToken)
		if next == "" || next == aws.ToString(token) {
			return out, nil
		}
		token = page.NextToken
	}
}

func (c *Collector) collectTopic(ctx context.Context, g *graph.Graph, arn string) {
	if arn == "" {
		return
	}
	out, err := c.SNS.GetTopicAttributes(ctx, &sns.GetTopicAttributesInput{TopicArn: aws.String(arn)})
	if err != nil {
		if !absent(err) {
			c.warnf("sns:GetTopicAttributes(%s): %v", arn, err)
		}
		return
	}

	attrs := make(map[string]string, 5)
	key := out.Attributes[snsAttrKMSKey]
	if key != "" {
		attrs["kms_key"] = key
	}
	attrs["encrypted"] = boolAttr(key != "")

	name := out.Attributes[snsAttrDisplayName]
	if name == "" {
		name = arnTail(arn)
	}

	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceTopicPolicy,
		raw:      out.Attributes[snsAttrPolicy],
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeTopic,
		Name:   name,
		Region: c.regionOrDefault(arn),
		Attrs:  attrs,
	})
}
