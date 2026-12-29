package respolicy

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/nitzama1/osprey/internal/graph"
)

func (c *Collector) collectLambda(ctx context.Context, g *graph.Graph) {
	if c.Lambda == nil {
		return
	}
	fns, err := c.listFunctions(ctx)
	if err != nil {
		c.warnf("lambda:ListFunctions: %v", err)
		return
	}
	for i := range fns {
		if ctx.Err() != nil {
			return
		}
		c.collectFunction(ctx, g, fns[i])
	}
}

func (c *Collector) listFunctions(ctx context.Context) ([]lambdatypes.FunctionConfiguration, error) {
	var (
		out    []lambdatypes.FunctionConfiguration
		marker *string
	)
	for {
		page, err := c.Lambda.ListFunctions(ctx, &lambda.ListFunctionsInput{Marker: marker})
		if err != nil {
			return out, err
		}
		out = append(out, page.Functions...)
		next := aws.ToString(page.NextMarker)
		if next == "" || next == aws.ToString(marker) {
			return out, nil
		}
		marker = page.NextMarker
	}
}

func (c *Collector) collectFunction(ctx context.Context, g *graph.Graph, fn lambdatypes.FunctionConfiguration) {
	arn := aws.ToString(fn.FunctionArn)
	name := aws.ToString(fn.FunctionName)
	if arn == "" || name == "" {
		return
	}

	attrs := make(map[string]string, 6)
	if runtime := string(fn.Runtime); runtime != "" {
		attrs["runtime"] = runtime
	}
	if handler := aws.ToString(fn.Handler); handler != "" {
		attrs["handler"] = handler
	}
	if key := aws.ToString(fn.KMSKeyArn); key != "" {
		attrs["kms_key"] = key
	}

	// The execution role is the function's credentials: whatever can influence
	// the function's execution holds that role. That is the same relationship
	// an instance profile gives an EC2 instance, so it is the same edge kind,
	// and it is what lets an exposure rule reach an escalation path two hops
	// out from an internet-facing function.
	if role := aws.ToString(fn.Role); role != "" {
		attrs["role"] = role
		g.AddNode(graph.Node{ID: role, Kind: graph.NodePrincipal, Type: "AWS::IAM::Role", Name: principalName(role)})
		g.AddEdge(graph.Edge{
			From:  arn,
			To:    role,
			Kind:  graph.EdgeCanAssume,
			Attrs: map[string]string{"reason": "lambda-execution-role"},
		})
	}

	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceFunctionPolicy,
		raw:      c.functionPolicy(ctx, name),
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeFunction,
		Name:   name,
		Region: c.regionOrDefault(arn),
		Attrs:  attrs,
	})
}

func (c *Collector) functionPolicy(ctx context.Context, name string) string {
	out, err := c.Lambda.GetPolicy(ctx, &lambda.GetPolicyInput{FunctionName: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("lambda:GetPolicy(%s): %v", name, err)
		}
		return ""
	}
	return aws.ToString(out.Policy)
}
