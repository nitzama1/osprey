package respolicy

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// defaultKeyPolicyName is the only policy name KMS accepts.
const defaultKeyPolicyName = "default"

func (c *Collector) collectKMS(ctx context.Context, g *graph.Graph) {
	if c.KMS == nil {
		return
	}
	keys, err := c.listKeys(ctx)
	if err != nil {
		c.warnf("kms:ListKeys: %v", err)
		return
	}
	for i := range keys {
		if ctx.Err() != nil {
			return
		}
		c.collectKey(ctx, g, keys[i])
	}
}

func (c *Collector) listKeys(ctx context.Context) ([]kmstypes.KeyListEntry, error) {
	var (
		out    []kmstypes.KeyListEntry
		marker *string
	)
	for {
		page, err := c.KMS.ListKeys(ctx, &kms.ListKeysInput{Marker: marker})
		if err != nil {
			return out, err
		}
		out = append(out, page.Keys...)
		next := aws.ToString(page.NextMarker)
		if !page.Truncated || next == "" || next == aws.ToString(marker) {
			return out, nil
		}
		marker = page.NextMarker
	}
}

func (c *Collector) collectKey(ctx context.Context, g *graph.Graph, key kmstypes.KeyListEntry) {
	arn := aws.ToString(key.KeyArn)
	id := aws.ToString(key.KeyId)
	if arn == "" || id == "" {
		return
	}

	attrs := make(map[string]string, 4)
	attrs["key_id"] = id

	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceKeyPolicy,
		raw:      c.keyPolicy(ctx, id),
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeKey,
		Name:   keyName(arn, id),
		Region: c.regionOrDefault(arn),
		Attrs:  attrs,
	})
}

func (c *Collector) keyPolicy(ctx context.Context, id string) string {
	out, err := c.KMS.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{
		KeyId:      aws.String(id),
		PolicyName: aws.String(defaultKeyPolicyName),
	})
	if err != nil {
		if !absent(err) {
			c.warnf("kms:GetKeyPolicy(%s): %v", id, err)
		}
		return ""
	}
	return aws.ToString(out.Policy)
}

// keyName prefers the "key/<uuid>" tail of the ARN so a report shows the same
// identifier the console does; a key ARN always carries one, but fall back to
// the raw key id rather than emit a nameless node.
func keyName(arn, id string) string {
	if i := strings.LastIndexByte(arn, '/'); i >= 0 {
		return arn[i+1:]
	}
	return id
}
