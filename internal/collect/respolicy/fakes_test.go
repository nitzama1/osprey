package respolicy

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go"
)

// The fakes below are the whole test transport: every AWS interaction in this
// package's tests goes through them, so no test can reach the network or ask
// for credentials. Each fake is a set of canned pages plus optional per-call
// errors; an unset error means the canned response is returned.

// apiErr builds an AWS-shaped error with a service error code, which is what
// the collector's absent() inspects.
func apiErr(code, message string) error {
	return &smithy.GenericAPIError{Code: code, Message: message}
}

// boom is a failure with no service error code — a transport or credential
// failure — so absent() must never classify it as "no policy".
func boom(what string) error {
	return fmt.Errorf("%s exploded", what)
}

type fakeS3 struct {
	pages       []*s3.ListBucketsOutput
	listErr     error
	policies    map[string]string
	policyErr   map[string]error
	pab         map[string]*s3.GetPublicAccessBlockOutput
	pabErr      map[string]error
	location    map[string]*s3.GetBucketLocationOutput
	locationErr map[string]error
	encryption  map[string]*s3.GetBucketEncryptionOutput
	encErr      map[string]error
	versioning  map[string]*s3.GetBucketVersioningOutput
	verErr      map[string]error

	calls int
}

func (f *fakeS3) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &s3.ListBucketsOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeS3) GetBucketPolicy(_ context.Context, in *s3.GetBucketPolicyInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	name := *in.Bucket
	if err := f.policyErr[name]; err != nil {
		return nil, err
	}
	doc, ok := f.policies[name]
	if !ok {
		return nil, apiErr("NoSuchBucketPolicy", "The bucket policy does not exist")
	}
	return &s3.GetBucketPolicyOutput{Policy: &doc}, nil
}

func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	name := *in.Bucket
	if err := f.pabErr[name]; err != nil {
		return nil, err
	}
	out, ok := f.pab[name]
	if !ok {
		return nil, apiErr("NoSuchPublicAccessBlockConfiguration", "not configured")
	}
	return out, nil
}

func (f *fakeS3) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	name := *in.Bucket
	if err := f.locationErr[name]; err != nil {
		return nil, err
	}
	if out, ok := f.location[name]; ok {
		return out, nil
	}
	return &s3.GetBucketLocationOutput{}, nil
}

func (f *fakeS3) GetBucketEncryption(_ context.Context, in *s3.GetBucketEncryptionInput, _ ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error) {
	name := *in.Bucket
	if err := f.encErr[name]; err != nil {
		return nil, err
	}
	if out, ok := f.encryption[name]; ok {
		return out, nil
	}
	return nil, apiErr("ServerSideEncryptionConfigurationNotFoundError", "not configured")
}

func (f *fakeS3) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	name := *in.Bucket
	if err := f.verErr[name]; err != nil {
		return nil, err
	}
	if out, ok := f.versioning[name]; ok {
		return out, nil
	}
	return &s3.GetBucketVersioningOutput{}, nil
}

type fakeKMS struct {
	pages     []*kms.ListKeysOutput
	listErr   error
	policies  map[string]string
	policyErr map[string]error

	calls int
}

func (f *fakeKMS) ListKeys(_ context.Context, _ *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &kms.ListKeysOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeKMS) GetKeyPolicy(_ context.Context, in *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	id := *in.KeyId
	if err := f.policyErr[id]; err != nil {
		return nil, err
	}
	doc, ok := f.policies[id]
	if !ok {
		return nil, apiErr("NotFoundException", "no policy")
	}
	return &kms.GetKeyPolicyOutput{Policy: &doc}, nil
}

type fakeLambda struct {
	pages     []*lambda.ListFunctionsOutput
	listErr   error
	policies  map[string]string
	policyErr map[string]error

	calls int
}

func (f *fakeLambda) ListFunctions(_ context.Context, _ *lambda.ListFunctionsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &lambda.ListFunctionsOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeLambda) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	name := *in.FunctionName
	if err := f.policyErr[name]; err != nil {
		return nil, err
	}
	doc, ok := f.policies[name]
	if !ok {
		return nil, apiErr("ResourceNotFoundException", "The resource you requested does not exist.")
	}
	return &lambda.GetPolicyOutput{Policy: &doc}, nil
}

type fakeSQS struct {
	pages   []*sqs.ListQueuesOutput
	listErr error
	attrs   map[string]map[string]string
	attrErr map[string]error

	calls int
}

func (f *fakeSQS) ListQueues(_ context.Context, _ *sqs.ListQueuesInput, _ ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &sqs.ListQueuesOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeSQS) GetQueueAttributes(_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	url := *in.QueueUrl
	if err := f.attrErr[url]; err != nil {
		return nil, err
	}
	attrs, ok := f.attrs[url]
	if !ok {
		return nil, apiErr("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")
	}
	return &sqs.GetQueueAttributesOutput{Attributes: attrs}, nil
}

type fakeSNS struct {
	pages   []*sns.ListTopicsOutput
	listErr error
	attrs   map[string]map[string]string
	attrErr map[string]error

	calls int
}

func (f *fakeSNS) ListTopics(_ context.Context, _ *sns.ListTopicsInput, _ ...func(*sns.Options)) (*sns.ListTopicsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &sns.ListTopicsOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeSNS) GetTopicAttributes(_ context.Context, in *sns.GetTopicAttributesInput, _ ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error) {
	arn := *in.TopicArn
	if err := f.attrErr[arn]; err != nil {
		return nil, err
	}
	attrs, ok := f.attrs[arn]
	if !ok {
		return nil, apiErr("NotFoundException", "Topic does not exist")
	}
	return &sns.GetTopicAttributesOutput{Attributes: attrs}, nil
}

type fakeECR struct {
	pages     []*ecr.DescribeRepositoriesOutput
	listErr   error
	policies  map[string]string
	policyErr map[string]error

	calls int
}

func (f *fakeECR) DescribeRepositories(_ context.Context, _ *ecr.DescribeRepositoriesInput, _ ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := f.calls
	f.calls++
	if i >= len(f.pages) {
		return &ecr.DescribeRepositoriesOutput{}, nil
	}
	return f.pages[i], nil
}

func (f *fakeECR) GetRepositoryPolicy(_ context.Context, in *ecr.GetRepositoryPolicyInput, _ ...func(*ecr.Options)) (*ecr.GetRepositoryPolicyOutput, error) {
	name := *in.RepositoryName
	if err := f.policyErr[name]; err != nil {
		return nil, err
	}
	doc, ok := f.policies[name]
	if !ok {
		return nil, apiErr("RepositoryPolicyNotFoundException", "Repository policy does not exist")
	}
	return &ecr.GetRepositoryPolicyOutput{PolicyText: &doc}, nil
}
