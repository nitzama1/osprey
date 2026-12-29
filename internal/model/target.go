package model

// TargetKind selects which collector or scanner applies to a target.
type TargetKind string

const (
	TargetAWSAccount     TargetKind = "aws-account"
	TargetTerraformDir   TargetKind = "terraform-dir"
	TargetContainerImage TargetKind = "container-image"
	TargetKubernetes     TargetKind = "kubernetes"
)

// Target describes one thing to scan. Credentials are deliberately absent:
// cloud access always comes from the AWS SDK default chain or a named profile,
// and is never stored by osprey.
type Target struct {
	Kind TargetKind `json:"kind"`

	// Profile is an AWS named profile; empty means the SDK default chain.
	Profile string `json:"profile,omitempty"`
	// Regions limits an AWS scan; empty means the account's enabled regions.
	Regions []string `json:"regions,omitempty"`

	// Path is a local filesystem path (Terraform directory, downloaded Lambda
	// bundle) for filesystem-oriented scanners.
	Path string `json:"path,omitempty"`
	// Image is a container image reference for registry scans.
	Image string `json:"image,omitempty"`
	// Kubeconfig overrides the default kubeconfig for Kubernetes scans.
	Kubeconfig string `json:"kubeconfig,omitempty"`
}
