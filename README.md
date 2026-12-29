# Osprey — privacy-first cloud security, on your machine

> **Osprey** is a working codename, pending trademark search.

## Vision

Osprey is an on-demand CSPM + IAM-graph + container/IaC scanner that runs entirely on the user's machine. Cloud read-only APIs go in; prioritized findings come out. It correlates misconfigurations, identity relationships, network exposure, and CVEs into the handful of **toxic combinations** that are actually exploitable together — the analysis enterprises buy a CNAPP for, without the CNAPP: no vendor infrastructure, no data egress to the vendor, and LLM analysis only via your own API key (BYOK) or a local Ollama endpoint. Zero telemetry, by design and by architecture — there is no vendor endpoint to send it to.

## Who it's for

DevOps engineers, SREs, freelancers, SMBs, and security consultants — people who cannot justify a $30k+ CNAPP contract, or who cannot send their cloud metadata to a third-party SaaS at any price. If you have AWS credentials and 5 minutes, you get a real security report.

## Install

```sh
curl -fsSL https://osprey-hq.com/install.sh | sh
```

That installs the CLI on macOS and Linux, after checking the archive's SHA-256 against the release's `checksums.txt` and refusing to install if they differ. It takes `--version <tag>` and `--dry-run`, never calls sudo, and does not install the desktop window. Read it before you run it — it is served from the same origin as the page that offers it: `curl -fsSL https://osprey-hq.com/install.sh | less`.

The desktop app, and Windows, are a deliberate download. Every link below points at the newest release, so it stays correct without being edited:

| Platform | Archive |
|---|---|
| macOS, Apple silicon | [osprey_macos_arm64.zip](https://github.com/nitzama1/osprey/releases/latest/download/osprey_macos_arm64.zip) — `Osprey.app`, CLI inside it |
| macOS, Intel | [osprey_macos_amd64.zip](https://github.com/nitzama1/osprey/releases/latest/download/osprey_macos_amd64.zip) |
| Linux x86-64 | [osprey_linux_amd64.tar.gz](https://github.com/nitzama1/osprey/releases/latest/download/osprey_linux_amd64.tar.gz) — CLI, desktop window, `.desktop` entry |
| Linux arm64 | [osprey_linux_arm64.tar.gz](https://github.com/nitzama1/osprey/releases/latest/download/osprey_linux_arm64.tar.gz) — **CLI only**, no desktop window: there is no arm64 cgo runner to build one on |
| Windows x86-64 | [osprey_windows_amd64.zip](https://github.com/nitzama1/osprey/releases/latest/download/osprey_windows_amd64.zip) — CLI, desktop window, `install.ps1` |
| All of them | [checksums.txt](https://github.com/nitzama1/osprey/releases/latest/download/checksums.txt) — `sha256sum --ignore-missing -c checksums.txt` |

Release notes and older versions are on the [releases page](https://github.com/nitzama1/osprey/releases).

**Neither macOS nor Windows is signed yet.** The macOS app is ad-hoc signed and not notarized, so macOS blocks the first launch of a browser download: open System Settings → Privacy & Security and click **Open Anyway**. The Windows executables carry no Authenticode signature, so SmartScreen shows "Windows protected your PC" on first launch; [the download page](https://osprey-hq.com/#download) carries the exact wording and the clicks past both. The `osprey` CLI installed by `install.sh` meets neither prompt. There is no Homebrew tap, Scoop bucket or winget manifest yet — when one exists, the command for it goes here instead of this sentence.

Then, with your existing AWS credentials:

```sh
osprey scan aws
```

That scans with whatever credentials you already have. To scan through a
dedicated read-only role instead — the recommended setup, and the only one that
works for a client account you do not own:

```sh
osprey onboard > audit-role.yaml        # CloudFormation for a SecurityAudit +
                                        # ViewOnlyAccess role, external-ID gated
aws cloudformation deploy --stack-name osprey-audit \
  --template-file audit-role.yaml --capabilities CAPABILITY_NAMED_IAM
osprey onboard --format profile --account <id> --external-id <id> >> ~/.aws/config
osprey scan aws --profile osprey-audit
```

Add `--with-prowler` / `--with-trivy` to fold in CSPM, container and IaC
findings; `osprey tools list` shows which engines this machine has.

## Desktop app, or browser — same console

```sh
osprey app                              # application window, no tab strip, own dock entry
osprey serve                            # browser tab; "Install" in Chrome/Edge makes it a
                                        # standalone app window with its own icon
scripts/build-desktop.sh                # package: macOS .app, Linux .desktop, Windows .exe
```

The packaged app puts the console in the operating system's own webview —
WKWebView, WebView2, WebKitGTK — with no browser and no bundled Chromium. Where
that is unavailable it falls back to an application-mode browser window, and
then to a tab. Every one of them is the same local server, the same API and the
same database, so nothing can drift between them.

## AI review

Configure one or more AI accounts — OpenAI, Anthropic, a local Ollama, or any
OpenAI-compatible endpoint — and osprey will scan and triage on a schedule
instead of waiting for you:

```sh
osprey ai accounts          # what is configured, and where inference happens
osprey ai review            # review the latest scan now
```

The model reads a **pseudonymized** digest: HMAC tokens in place of every ARN,
account id and IP address, with the mapping kept in your local database. It is
an analyst, not a driver — osprey's pipeline is fixed code, the model's only
output is schema-constrained JSON, and it cannot start actions, reach your
cloud, or change anything. An Ollama account on localhost sends nothing off the
machine at all.

## Continuous monitoring

The same binary runs unattended, in or out of a cluster:

```sh
osprey worker --slack-webhook "$SLACK_URL"     # rescan every 6h, poll CloudTrail every 5m
helm install osprey-worker deploy/helm/osprey-worker \
  --set aws.roleArn=arn:aws:iam::<id>:role/OspreyAudit \
  --set webhooks.existingSecret=osprey-alerts
```

It alerts only on findings that appeared or were fixed since the previous scan,
plus a fixed list of fifteen high-risk CloudTrail events. It is read-only and
alert-only: no admission control, no runtime sensor, no writable verb anywhere.

## Free and open source

osprey is free, and its source is open under [Apache-2.0](LICENSE). Every capability is in every install: the CLI scans (CSPM, IAM graph, container, IaC), the deterministic toxic-combination rules, JSON/HTML reports, the console and desktop app, AI analysis on your own key, and the worker with Slack/Teams alerts. There is no trial, no license key and no account, and nothing on your machine counts down. The code still contains a license check from an earlier plan; it is switched off in every build ([docs/02 §5](docs/02-architecture.md#5-entitlement-model)).

You pay your own cloud-API and LLM-token costs. The vendor runs no servers — there is nothing to host, nothing to breach, nothing to subpoena.

## The privacy contract

> Your cloud metadata never leaves your machine. The only outbound calls are to your cloud provider, your chosen LLM endpoint, your Slack or Teams webhook if you set one, and — when you opt into an external engine — the release and database endpoints that engine needs (see the egress allowlist in [docs/02 §4](docs/02-architecture.md#4-data-flow)). There is no telemetry.

## Documentation

| Document | Contents |
|---|---|
| [docs/01-mvp-scope.md](docs/01-mvp-scope.md) | MVP feature set: desktop v1.0 (AWS), K8s worker, snapshot-avoidance strategy |
| [docs/02-architecture.md](docs/02-architecture.md) | Tech stack, scanner integration contract, data-flow diagram, entitlement model |
| [docs/03-ai-llm-strategy.md](docs/03-ai-llm-strategy.md) | Toxic-combination pipeline, token budgeting, Ollama fallback, deterministic remediation |
| [docs/04-legal-guardrails.md](docs/04-legal-guardrails.md) | What osprey may read, dependency license policy + verified matrix |

## Build and contribute

Go 1.26 builds the CLI; the console bundle it embeds is already committed.

```sh
go build ./cmd/osprey
go test ./...
```

Changing the console needs Node: `npm ci && npm run build` in `web/`, and commit `internal/web/dist` with it. Questions, bugs and ideas go to [GitHub Issues](https://github.com/nitzama1/osprey/issues). Never paste real scan output into one: it names your infrastructure.

## License

[Apache-2.0](LICENSE).
