# Deliberately insecure fixture for the live Trivy test: SSH open to the whole
# internet, which `trivy config` reports as AVD-AWS-0107. It is never applied.
resource "aws_security_group" "open_ssh" {
  name        = "osprey-live-fixture"
  description = "fixture"

  ingress {
    description = "ssh from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
