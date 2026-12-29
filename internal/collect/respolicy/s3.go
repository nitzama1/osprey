package respolicy

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/nitzama1/osprey/internal/graph"
)

func (c *Collector) collectS3(ctx context.Context, g *graph.Graph) {
	if c.S3 == nil {
		return
	}
	buckets, err := c.listBuckets(ctx)
	if err != nil {
		c.warnf("s3:ListBuckets: %v", err)
		return
	}
	for i := range buckets {
		if ctx.Err() != nil {
			return
		}
		c.collectBucket(ctx, g, buckets[i])
	}
}

func (c *Collector) listBuckets(ctx context.Context) ([]s3types.Bucket, error) {
	var (
		out   []s3types.Bucket
		token *string
	)
	for {
		page, err := c.S3.ListBuckets(ctx, &s3.ListBucketsInput{ContinuationToken: token})
		if err != nil {
			return out, err
		}
		out = append(out, page.Buckets...)
		next := aws.ToString(page.ContinuationToken)
		if next == "" || next == aws.ToString(token) {
			return out, nil
		}
		token = page.ContinuationToken
	}
}

func (c *Collector) collectBucket(ctx context.Context, g *graph.Graph, b s3types.Bucket) {
	name := aws.ToString(b.Name)
	if name == "" {
		return
	}
	region := aws.ToString(b.BucketRegion)
	if region == "" {
		region = c.bucketLocation(ctx, name)
	}
	arn := aws.ToString(b.BucketArn)
	if arn == "" {
		arn = bucketARN(name, region, c.Region)
	}

	attrs := make(map[string]string, 12)
	attrs["location"] = region
	suppress := c.bucketPublicAccessBlock(ctx, name, attrs)
	c.bucketEncryption(ctx, name, attrs)
	c.bucketVersioning(ctx, name, attrs)

	summary := c.applyPolicy(g, resourcePolicy{
		resource: arn,
		source:   sourceBucketPolicy,
		raw:      c.bucketPolicy(ctx, name),
		suppress: suppress,
	})
	summary.stamp(attrs)

	g.AddNode(graph.Node{
		ID:     arn,
		Kind:   graph.NodeResource,
		Type:   TypeBucket,
		Name:   name,
		Region: region,
		Attrs:  attrs,
	})
}

// bucketARN synthesizes an S3 bucket ARN.
//
// ListBuckets returns a name; the BucketArn field is populated for directory
// buckets only. S3's ARN grammar carries neither region nor account because
// bucket names are globally unique, so the only variable is the partition,
// which follows from the bucket's region (falling back to the collector's when
// the location lookup failed):
//
//	arn:<partition>:s3:::<bucket>
func bucketARN(name, region, fallbackRegion string) string {
	if region == "" {
		region = fallbackRegion
	}
	return "arn:" + partitionFor(region) + ":s3:::" + name
}

// bucketLocation resolves a bucket's region. GetBucketLocation answers with an
// empty constraint for us-east-1 and the legacy alias "EU" for eu-west-1, both
// of which have to be expanded before they can seed an ARN partition.
func (c *Collector) bucketLocation(ctx context.Context, name string) string {
	out, err := c.S3.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("s3:GetBucketLocation(%s): %v", name, err)
		}
		return ""
	}
	switch out.LocationConstraint {
	case "":
		return "us-east-1"
	case s3types.BucketLocationConstraintEu:
		return "eu-west-1"
	default:
		return string(out.LocationConstraint)
	}
}

func (c *Collector) bucketPolicy(ctx context.Context, name string) string {
	out, err := c.S3.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("s3:GetBucketPolicy(%s): %v", name, err)
		}
		return ""
	}
	return aws.ToString(out.Policy)
}

// bucketPublicAccessBlock records the block settings and returns the controls,
// if any, that make an anonymous policy statement unexercisable.
//
// BlockPublicPolicy rejects and ignores public bucket policies outright;
// RestrictPublicBuckets keeps a public policy usable only by principals inside
// the account and AWS services. Either one means an anonymous statement does
// not reach the internet, so either one suppresses the exposes edge.
//
// A genuine API failure returns no suppression on purpose: with the control
// state unknown, reporting a possible public bucket and a warning beats
// silently deciding the bucket is safe.
func (c *Collector) bucketPublicAccessBlock(ctx context.Context, name string, attrs map[string]string) string {
	out, err := c.S3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("s3:GetPublicAccessBlock(%s): %v", name, err)
			return ""
		}
		// No configuration at all is the same as every setting off.
		out = &s3.GetPublicAccessBlockOutput{}
	}

	cfg := out.PublicAccessBlockConfiguration
	if cfg == nil {
		cfg = &s3types.PublicAccessBlockConfiguration{}
	}
	blockACLs := aws.ToBool(cfg.BlockPublicAcls)
	ignoreACLs := aws.ToBool(cfg.IgnorePublicAcls)
	blockPolicy := aws.ToBool(cfg.BlockPublicPolicy)
	restrict := aws.ToBool(cfg.RestrictPublicBuckets)

	attrs["block_public_acls"] = boolAttr(blockACLs)
	attrs["ignore_public_acls"] = boolAttr(ignoreACLs)
	attrs["block_public_policy"] = boolAttr(blockPolicy)
	attrs["restrict_public_buckets"] = boolAttr(restrict)

	set := 0
	for _, on := range [...]bool{blockACLs, ignoreACLs, blockPolicy, restrict} {
		if on {
			set++
		}
	}
	switch set {
	case 4:
		attrs["public_access_block"] = "true"
	case 0:
		attrs["public_access_block"] = "false"
	default:
		attrs["public_access_block"] = "partial"
	}

	var reasons []string
	if blockPolicy {
		reasons = append(reasons, "s3:BlockPublicPolicy")
	}
	if restrict {
		reasons = append(reasons, "s3:RestrictPublicBuckets")
	}
	return strings.Join(reasons, ",")
}

// bucketEncryption stamps the default encryption posture. On a genuine failure
// the attributes are left unset rather than guessed: rules select on
// encrypted="false", and inventing that value from an AccessDenied would
// manufacture a finding.
func (c *Collector) bucketEncryption(ctx context.Context, name string, attrs map[string]string) {
	out, err := c.S3.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("s3:GetBucketEncryption(%s): %v", name, err)
			return
		}
		attrs["encrypted"] = "false"
		return
	}
	cfg := out.ServerSideEncryptionConfiguration
	if cfg == nil {
		attrs["encrypted"] = "false"
		return
	}
	for i := range cfg.Rules {
		def := cfg.Rules[i].ApplyServerSideEncryptionByDefault
		if def == nil {
			continue
		}
		attrs["encrypted"] = "true"
		attrs["encryption_algorithm"] = string(def.SSEAlgorithm)
		if key := aws.ToString(def.KMSMasterKeyID); key != "" {
			attrs["kms_key"] = key
		}
		return
	}
	attrs["encrypted"] = "false"
}

// bucketVersioning stamps versioning state. An unversioned bucket makes an
// object delete unrecoverable, which is what turns a delete grant into a
// ransomware path.
func (c *Collector) bucketVersioning(ctx context.Context, name string, attrs map[string]string) {
	out, err := c.S3.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(name)})
	if err != nil {
		if !absent(err) {
			c.warnf("s3:GetBucketVersioning(%s): %v", name, err)
		}
		return
	}
	switch out.Status {
	case s3types.BucketVersioningStatusEnabled:
		attrs["versioning"] = "enabled"
	case s3types.BucketVersioningStatusSuspended:
		attrs["versioning"] = "suspended"
	default:
		attrs["versioning"] = "disabled"
	}
	attrs["mfa_delete"] = boolAttr(out.MFADelete == s3types.MFADeleteStatusEnabled)
}
