package iam

import (
	"context"

	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// details is the account authorization snapshot, accumulated across pages.
type details struct {
	users    []iamtypes.UserDetail
	roles    []iamtypes.RoleDetail
	groups   []iamtypes.GroupDetail
	policies []iamtypes.ManagedPolicyDetail
}

// fetchDetails pages GetAccountAuthorizationDetails to exhaustion.
//
// Pagination is the whole point of this function: IAM returns roughly a hundred
// entities per page, so a collector that reads only the first page silently
// reports a fraction of the account and every downstream "no escalation path
// found" becomes a lie. Failure of the first page is fatal — there is no graph
// to build. Failure of a later page is partial: the pages already read are
// real, so they are kept and the gap is reported as a warning.
func (c *Collector) fetchDetails(ctx context.Context) (*details, error) {
	filter := c.Filter
	if len(filter) == 0 {
		filter = defaultFilter[:]
	}

	d := &details{}
	var marker *string
	for page := 0; ; page++ {
		out, err := c.API.GetAccountAuthorizationDetails(ctx, &awsiam.GetAccountAuthorizationDetailsInput{
			Filter: filter,
			Marker: marker,
		})
		if err != nil {
			if page == 0 {
				return nil, err
			}
			c.warnf("iam:GetAccountAuthorizationDetails: page %d: %v", page+1, err)
			return d, nil
		}
		if out == nil {
			c.warnf("iam:GetAccountAuthorizationDetails: page %d: empty response", page+1)
			return d, nil
		}

		d.users = append(d.users, out.UserDetailList...)
		d.roles = append(d.roles, out.RoleDetailList...)
		d.groups = append(d.groups, out.GroupDetailList...)
		d.policies = append(d.policies, out.Policies...)

		next := deref(out.Marker)
		if !out.IsTruncated || next == "" {
			return d, nil
		}
		// A marker that does not advance would page forever. Treat it as a
		// broken response rather than hanging the scan.
		if marker != nil && next == *marker {
			c.warnf("iam:GetAccountAuthorizationDetails: page %d: marker did not advance, stopping pagination", page+1)
			return d, nil
		}
		marker = &next
	}
}

// credentialState reads the two per-user posture facts the rule vocabulary
// needs and that GetAccountAuthorizationDetails does not return: whether the
// user has a second factor, and whether it holds long-lived keys.
//
// This costs two calls per user. That is the price of being able to state the
// facts rather than leave them absent, and the rules are written against an
// absent attribute never matching, so a failure here degrades to "unknown"
// rather than to a false "no MFA".
func (c *Collector) credentialState(ctx context.Context, user string, attrs map[string]string) {
	if user == "" {
		return
	}
	if mfa, ok := c.hasMFA(ctx, user); ok {
		if mfa {
			attrs["mfa"] = "true"
		} else {
			attrs["mfa"] = "false"
		}
	}
	if state, ok := c.accessKeyState(ctx, user); ok {
		attrs["access_keys"] = state
	}
}

func (c *Collector) hasMFA(ctx context.Context, user string) (bool, bool) {
	var marker *string
	for {
		out, err := c.API.ListMFADevices(ctx, &awsiam.ListMFADevicesInput{
			UserName: &user,
			Marker:   marker,
		})
		if err != nil {
			c.warnf("iam:ListMFADevices: user %q: %v", user, err)
			return false, false
		}
		if out == nil {
			c.warnf("iam:ListMFADevices: user %q: empty response", user)
			return false, false
		}
		if len(out.MFADevices) > 0 {
			return true, true
		}
		next := deref(out.Marker)
		if !out.IsTruncated || next == "" || (marker != nil && next == *marker) {
			return false, true
		}
		marker = &next
	}
}

// accessKeyState reports "active" when at least one key can currently sign
// requests, "inactive" when keys exist but are all disabled, and "none" when
// the user has no keys at all. The three are distinct postures: an inactive key
// is dormant credential material, not the absence of it.
func (c *Collector) accessKeyState(ctx context.Context, user string) (string, bool) {
	var (
		marker *string
		any    bool
	)
	for {
		out, err := c.API.ListAccessKeys(ctx, &awsiam.ListAccessKeysInput{
			UserName: &user,
			Marker:   marker,
		})
		if err != nil {
			c.warnf("iam:ListAccessKeys: user %q: %v", user, err)
			return "", false
		}
		if out == nil {
			c.warnf("iam:ListAccessKeys: user %q: empty response", user)
			return "", false
		}
		for _, key := range out.AccessKeyMetadata {
			any = true
			if key.Status == iamtypes.StatusTypeActive {
				return "active", true
			}
		}
		next := deref(out.Marker)
		if !out.IsTruncated || next == "" || (marker != nil && next == *marker) {
			break
		}
		marker = &next
	}
	if any {
		return "inactive", true
	}
	return "none", true
}

// resolveManagedPolicy fetches the default version of a managed policy that was
// not part of the authorization-details listing — in practice an AWS-managed
// policy such as AdministratorAccess. Two calls are needed because the default
// version ID and the document live on different operations.
func (c *Collector) resolveManagedPolicy(ctx context.Context, arn string) (*iamtypes.ManagedPolicyDetail, bool) {
	meta, err := c.API.GetPolicy(ctx, &awsiam.GetPolicyInput{PolicyArn: &arn})
	if err != nil {
		c.warnf("iam:GetPolicy: policy %s: %v", arn, err)
		return nil, false
	}
	if meta == nil || meta.Policy == nil {
		c.warnf("iam:GetPolicy: policy %s: empty response", arn)
		return nil, false
	}

	version := deref(meta.Policy.DefaultVersionId)
	if version == "" {
		c.warnf("iam:GetPolicy: policy %s: no default version reported", arn)
		return nil, false
	}

	ver, err := c.API.GetPolicyVersion(ctx, &awsiam.GetPolicyVersionInput{
		PolicyArn: &arn,
		VersionId: &version,
	})
	if err != nil {
		c.warnf("iam:GetPolicyVersion: policy %s version %s: %v", arn, version, err)
		return nil, false
	}
	if ver == nil || ver.PolicyVersion == nil || ver.PolicyVersion.Document == nil {
		c.warnf("iam:GetPolicyVersion: policy %s version %s: no document returned", arn, version)
		return nil, false
	}

	detail := &iamtypes.ManagedPolicyDetail{
		Arn:              meta.Policy.Arn,
		AttachmentCount:  meta.Policy.AttachmentCount,
		DefaultVersionId: meta.Policy.DefaultVersionId,
		IsAttachable:     meta.Policy.IsAttachable,
		Path:             meta.Policy.Path,
		PolicyId:         meta.Policy.PolicyId,
		PolicyName:       meta.Policy.PolicyName,
		PolicyVersionList: []iamtypes.PolicyVersion{{
			Document:         ver.PolicyVersion.Document,
			IsDefaultVersion: true,
			VersionId:        ver.PolicyVersion.VersionId,
		}},
	}
	return detail, true
}
