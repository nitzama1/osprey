package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/onboard"
)

const onboardLong = `Print the artifacts that create osprey's read-only audit role.

The role attaches the AWS-managed SecurityAudit and ViewOnlyAccess policies and
nothing else: it can read configuration, and it cannot change anything, read
object data, or create snapshots. Its trust policy is gated on an external id
that osprey generates locally, so learning the role ARN is not enough to assume
it.

Nothing is applied. The artifact goes to stdout and the instructions go to
stderr, so this works:

    osprey onboard > audit-role.yaml
    aws cloudformation deploy --stack-name osprey-audit \
      --template-file audit-role.yaml --capabilities CAPABILITY_NAMED_IAM

The account and trusted principal default to the identity your current
credentials resolve to, which is the single-account case. For a consultant
scanning a client account, pass --trust-principal (your ARN) and --account (the
client's).`

func newOnboardCommand() *cobra.Command {
	var (
		params  onboard.Params
		format  string
		outPath string
	)

	cmd := &cobra.Command{
		Use:   "onboard",
		Short: "Print the read-only audit role template and the profile that uses it",
		Long:  onboardLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := resolveIdentity(cmd, &params); err != nil {
				return err
			}
			if params.ExternalID == "" {
				generated, err := onboard.NewExternalID()
				if err != nil {
					return err
				}
				params.ExternalID = generated
			}
			if err := params.Validate(); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if outPath != "" {
				f, err := os.Create(outPath)
				if err != nil {
					return fmt.Errorf("create %s: %w", outPath, err)
				}
				defer f.Close()
				out = f
			}

			switch format {
			case "cloudformation":
				if err := params.CloudFormation(out); err != nil {
					return err
				}
			case "terraform":
				if err := params.Terraform(out); err != nil {
					return err
				}
			case "profile":
				if err := params.Profile(out); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unknown format %q: use cloudformation, terraform or profile", format)
			}

			if outPath != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s\n", outPath)
			}
			printNextSteps(cmd.ErrOrStderr(), params, format, outPath)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&format, "format", "cloudformation",
		"artifact to print: cloudformation, terraform or profile")
	flags.StringVar(&outPath, "out", "", "write the artifact to this path instead of stdout")
	flags.StringVar(&params.RoleName, "role-name", onboard.DefaultRoleName, "name of the audit role")
	flags.StringVar(&params.TrustPrincipal, "trust-principal", "",
		"ARN allowed to assume the role (defaults to the root of your current account)")
	flags.StringVar(&params.Account, "account", "",
		"account the role is created in (defaults to your current account)")
	flags.StringVar(&params.ExternalID, "external-id", "",
		"external id gating the trust policy (a fresh one is generated when omitted)")
	flags.StringVar(&params.ProfileName, "profile-name", onboard.DefaultProfileName,
		"name of the AWS profile that will assume the role")
	flags.StringVar(&params.SourceProfile, "source-profile", "default",
		"profile holding the credentials that assume the role")
	flags.StringVar(&params.Region, "region", "", "default region for the generated profile")

	return cmd
}

// resolveIdentity fills the account and trust principal from the caller's own
// credentials. It is skipped entirely when both are supplied, so the command
// stays usable with no AWS access at all — the artifacts are text, and a user
// preparing them for someone else's account should not need that account.
func resolveIdentity(cmd *cobra.Command, params *onboard.Params) error {
	if params.Account != "" && params.TrustPrincipal != "" {
		return nil
	}

	ctx := cmd.Context()
	cfg, err := awsscan.LoadConfig(ctx, params.SourceProfile, params.Region)
	if err == nil {
		var account string
		if account, err = awsscan.CallerAccount(ctx, cfg); err == nil {
			if params.Account == "" {
				params.Account = account
			}
			if params.TrustPrincipal == "" {
				params.TrustPrincipal = "arn:aws:iam::" + account + ":root"
			}
			return nil
		}
	}
	return fmt.Errorf("could not resolve your AWS identity (%w)\n"+
		"pass --account and --trust-principal to generate the artifacts without credentials", err)
}

// printNextSteps writes the runbook to stderr so redirecting stdout still
// yields a clean artifact file.
func printNextSteps(w io.Writer, params onboard.Params, format, outPath string) {
	fmt.Fprintf(w, "\nexternal id: %s\n", params.ExternalID)
	fmt.Fprintln(w, "  Keep it: the profile that assumes the role has to send the same value,")
	fmt.Fprintln(w, "  and it cannot be recovered from the role afterwards.")

	switch format {
	case "cloudformation":
		file := outPath
		if file == "" {
			file = "audit-role.yaml"
			fmt.Fprintf(w, "\nsave the template, then:\n")
		} else {
			fmt.Fprintf(w, "\ndeploy it:\n")
		}
		fmt.Fprintf(w, "  aws cloudformation deploy --stack-name osprey-audit \\\n"+
			"    --template-file %s --capabilities CAPABILITY_NAMED_IAM\n", file)
	case "terraform":
		fmt.Fprintf(w, "\napply it with your usual Terraform workflow, then:\n")
	}

	if format != "profile" {
		fmt.Fprintf(w, "\nthen add the profile:\n  osprey onboard --format profile --account %s --external-id %s >> ~/.aws/config\n",
			params.Account, params.ExternalID)
	}
	fmt.Fprintf(w, "\nand scan:\n  osprey scan aws --profile %s\n", params.ProfileName)
}
