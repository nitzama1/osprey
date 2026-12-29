package respolicy

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"

	"github.com/nitzama1/osprey/internal/graph"
)

func (c *Collector) collectECR(ctx context.Context, g *graph.Graph) {
	if c.ECR == nil {
		return
	}
	repos, err := c.listRepositories(ctx)
	if err != nil {
		c.warnf("ecr:DescribeRepositories: %v", err)
		return
	}
	for i := range repos {
		if ctx.Err() != nil {
			return
		}
		c.collectRepository(ctx, g, repos[i])
	}
}

func (c *Collector) listRepositories(ctx context.Context) ([]ecrtypes.Repository, error) {
	var (
		out   []ecrtypes.Repository
		token *string
	)
	for {
		page, err := c.ECR.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{NextToken: token})
		if err != nil {
			return out, err
		}
		out = append(out, page.Repositories...)
		next := aws.ToString(page.NextToken)
		if next == "" || next == aws.ToString(token) {
			return out, nil
		}
		token = page.NextToken
	}
}

func (c *Collector) collectRepository(ctx context.Context, g *graph.Graph, repo ecrtypes.Repository) {
	arn := aws.ToString(repo.RepositoryArn)
	name := aws.ToString(repo.RepositoryName)
	if arn == "" || name == "" {
		return
	}

	attrs := make(map[string]string, 8)
	if uri := aws.ToString(repo.RepositoryUri); uri != "" {
		attrs["uri"] = uri
	}
	if registry := aws.ToString(repo.RegistryId); registry != "" {
		attrs["registry_id"] = registry
	}
	if mutability := string(repo.ImageTagMutability); mutability != "" {
		attrs["tag_mutability"] = mutability
	}
	attrs["scan_on_push"] = boolAttr(repo.ImageScanningConfiguration != nil &&
		repo.ImageScanningConfiguration.ScanOnPush)
	if enc := repo.EncryptionConfiguration; enc != nil {
		attrs["encryption_type"] = string(enc.EncryptionType)
		if key := aws.ToString(enc.KmsKey); key != "" {
			attrs["kms_key"] = key
		}
	}

	registryID := aws.ToString(repo.RegistryId)
	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceRepositoryPolicy,
		raw:      c.repositoryPolicy(ctx, name, registryID),
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeRepository,
		Name:   name,
		Region: c.regionOrDefault(arn),
		Attrs:  attrs,
	})
}

func (c *Collector) repositoryPolicy(ctx context.Context, name, registryID string) string {
	in := &ecr.GetRepositoryPolicyInput{RepositoryName: aws.String(name)}
	if registryID != "" {
		in.RegistryId = aws.String(registryID)
	}
	out, err := c.ECR.GetRepositoryPolicy(ctx, in)
	if err != nil {
		if !absent(err) {
			c.warnf("ecr:GetRepositoryPolicy(%s): %v", name, err)
		}
		return ""
	}
	return aws.ToString(out.PolicyText)
}
