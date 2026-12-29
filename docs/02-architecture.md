# 02 — Architecture

Osprey is a single static Go binary that orchestrates pinned scanner subprocesses, builds an IAM property graph in local SQLite, and serves the GUI as an embedded web app bound to localhost. Every byte of cloud metadata stays on the user's machine; the egress allowlist in §4 is the complete list of network destinations the binary can ever contact.

**Decisions in this document**

- Single static Go binary; CLI via `spf13/cobra`; the GUI is an embedded React+TypeScript SPA served on `127.0.0.1` (`go:embed`).
- One UI, four front doors: browser tab, application-mode browser window, installable PWA, and a native-webview desktop binary. Tauri is dropped, not deferred (§1.1).
- Scanners integrate exec-only behind a small Go interface — no scanner code is linked or redistributed.
- SQLite is the only datastore; secrets live in the OS keychain.
- Egress is a closed allowlist of five destinations; there is no vendor endpoint.
- One product, not an open-core split. Production builds are currently free (`entitle.FreeForNow`): every install resolves to state `free`, with every capability and no trial clock. The paid model — a 30-day trial recorded in the local database, then a license key, gating scanning, correlation of imported output, the worker and every model call but never reading recorded scans — is kept dormant behind that constant (§5).
- License enforcement is offline Ed25519 signature verification — honor-system, no phone-home.

## §1 Stack decision

Single static Go binary. CLI via `spf13/cobra`. `osprey serve` starts an HTTP server bound to `127.0.0.1` serving an embedded React+TypeScript SPA via `go:embed`; the GUI is this SPA.

The comparison table that justifies the choice:

| Option | Binary/runtime | Memory | CLI+GUI code sharing | Signing/notarization burden | Verdict |
|---|---|---|---|---|---|
| Go binary + embedded web UI | ~40–60 MB static | Low | One binary, one codebase | Standard binary signing | **Chosen: v1.0** |
| Tauri (Rust shell) | Small | Low | Needs IPC bridge to Go core or Rust rewrite | Higher (bundle per-OS) | Rejected — see §1.1 |
| Electron | 150 MB+ | High | Same bridge problem | Highest | Rejected |
| Pure CLI only | Smallest | Lowest | No GUI | n/a | Rejected — the console is half the product |

### §1.1 Desktop shell — one UI, three front doors

**Decision: the OS webview, in a second binary, with browser fallbacks.** The Tauri wrapper previously scheduled for v1.5 is dropped. It would have added a Rust toolchain and an IPC bridge to reach a Go core that already speaks HTTP on loopback — the bridge is the thing being paid for, and there is nothing for it to carry.

The window is the only thing that differs between the three ways to run the console:

| Front door | Window | Built from |
|---|---|---|
| `osprey serve` | Browser tab | `cmd/osprey` (static, CGO-free) |
| `osprey app` | Chromium-family application window (`--app=`), private profile, own dock/taskbar entry | `cmd/osprey` (static, CGO-free) |
| Osprey.app / `osprey-desktop` | Native OS webview: WKWebView, WebView2, WebKitGTK | `cmd/osprey-desktop` built `-tags desktop` (cgo) |
| Any browser | Installed as a PWA — standalone window, own icon — from the web manifest the binary serves | same SPA, no extra build |

All four are the same server, the same API and the same embedded SPA. There is no second UI implementation and no IPC protocol, which is what makes it impossible for the desktop build and the browser to drift apart.

Consequences, stated plainly:

- **cgo is quarantined.** Only `cmd/osprey-desktop` needs it. `osprey` stays static, so it still cross-compiles freely and still ships in a distroless worker image.
- **The native layer degrades instead of failing.** No WebView2 runtime on Windows, no WebKitGTK on Linux, or a build without the tag: `osprey-desktop` reports that and falls back to an application-mode browser window, then to a browser tab. The user gets the console either way.
- **One console per machine.** A second launch probes the loopback port window for an `X-Osprey` health response and opens a window against the running instance rather than starting a rival server on the same SQLite file.
- **Packaging is per-platform** (`scripts/build-desktop.sh`): a macOS `.app` whose bundle executable is the desktop binary, a Linux tree with a `.desktop` entry and icons, and a Windows `-H=windowsgui` build with a Start-menu shortcut. cgo does not cross-compile without a target toolchain, so each artifact is built on its own platform — which the macOS signing and notarization steps require anyway.

## §2 Scanner integration contract

Exec-only adapters; no scanner code is linked into the binary.

```go
type Scanner interface { Name() string; Version() string; EnsureInstalled(ctx context.Context) error; Run(ctx context.Context, target Target) ([]Finding, error) }
```

- **Pinning & installation.** Provisioning follows how upstream actually ships. Engines that publish a standalone release asset (Trivy) are pinned to a version + SHA-256 and downloaded on first run from upstream GitHub releases into `~/.osprey/tools/<name>/<version>/`; the digest is taken over the executable osprey runs, not over the archive it arrived in, and a mismatch is fatal. Engines published only as a language package (Prowler ships to PyPI, Docker Hub and container images — its GitHub releases carry no binaries) cannot be digest-pinned: osprey locates the copy the user installed, compares `--version` against the pinned version, and refuses only on a major-version difference, which is where the output format osprey parses would change. Osprey never bundles or redistributes scanner binaries — this keeps the vendor outside GPL/AGPL distribution obligations entirely and keeps `NOTICE` minimal ([docs/04](04-legal-guardrails.md) depends on this).
- **Pins are data, not code.** `internal/scanner/pins.json` holds the versions, asset names and digests; `scripts/pin-tools.sh` regenerates a digest by downloading the real asset and extracting the member, so no pin is ever hand-written. `osprey tools list` reports what this machine has; `osprey tools install` provisions it. `go test -tags live ./internal/scanner/` verifies a pin against the live upstream release.
- **Normalized `Finding` schema**, OCSF-aligned. Fields: `id`, `source` (`prowler`|`trivy`|`native`), `rule_id`, `severity`, `resource_arn`, `resource_type`, `region`, `title`, `description`, `remediation_template_id?`, `raw` (source JSON), `first_seen`, `last_seen`.
- **Failure handling.** Scanner exit ≠ 0 or unparseable JSON → the scan result is marked `partial`, stderr is captured into the report, and the run continues with remaining scanners. Missing network for a tool download → hard error with offline-install instructions.

## §3 Storage & secrets

- **SQLite** at `~/.osprey/osprey.db`: findings, IAM graph, scan history, HMAC pseudonym map.
- **Cloud credentials: never stored.** Always the AWS SDK default chain or a named profile.
- **LLM API keys + GitHub token:** OS keychain (macOS Keychain / Windows Credential Manager / Secret Service) via a keyring library; fallback is a `0600` file with a startup warning.

### §3.1 Configuration

Persisted settings live in the database's `meta` table as one JSON row, not in a config file: there is already exactly one piece of state on this machine, and a second file would be another thing to find, back up and disagree with. `internal/settings` owns the shape; `osprey config show` prints it; the console's Settings page edits it.

Precedence is fixed everywhere — **explicit flag > stored setting > built-in default**. It is resolved per flag with pflag's `Changed`, not by testing for a zero value, so `--with-prowler=false` can turn off a stored `true` for one run. A setting the CLI ignored would make the page decorative; a setting a flag could not override would make the command line lie about what it is about to do.

Secrets in that row — webhook URLs, the licence token — are write-only over the API: it reports whether one is set and never returns it, so no screenshot of the settings page can carry a credential. `$OSPREY_LICENSE` still wins over a stored token, because an environment set by a deployment must not be overridden by a laptop's database.

## §4 Data flow

```mermaid
flowchart LR
    subgraph laptop["User's laptop (trust boundary)"]
        ui["CLI / embedded UI"]
        scanners["Scanner subprocesses<br/>(Prowler, Trivy)"]
        engine["Rule engine +<br/>IAM graph"]
        db[("SQLite<br/>~/.osprey/osprey.db")]
        ui --> scanners
        scanners --> engine
        engine --> db
        db --> ui
    end
    ui -->|"read-only API calls"| aws["AWS APIs"]
    ui -->|"pseudonymized digests"| llm["LLM endpoint<br/>(OpenAI / Anthropic / localhost Ollama)"]
    ui -->|"PR command only"| gh["GitHub API"]
    scanners -->|"first-run download"| rel["Upstream GitHub releases"]
    engine -->|"worker alerts only"| hook["Slack/Teams webhook"]
```

Egress allowlist — this table is exhaustive:

| Destination | When | What data |
|---|---|---|
| AWS APIs | Every scan | Read-only API requests; responses stay local |
| LLM endpoint (user-chosen per account: OpenAI / Anthropic / Ollama / any OpenAI-compatible endpoint) | Only when an AI account is configured, and only for a review the user asked for or scheduled | Pseudonymized attack-surface units only — HMAC tokens in place of ARNs, account ids and addresses, never raw configs ([docs/03](03-ai-llm-strategy.md) defines it). An Ollama account on loopback sends nothing off the machine, and the console labels it as such |
| GitHub API | Only on the PR command | Rendered Terraform fix + finding evidence for the PR body |
| Upstream GitHub releases | First run / tool update of a release-distributed engine | Nothing sent; scanner binary downloaded and checksum-verified |
| Engine content endpoints (`ghcr.io`, `mirror.gcr.io`) | Only while an external engine runs | Nothing sent; Trivy pulls its own vulnerability and misconfiguration databases. Osprey does not proxy or cache them, and the engine is skipped entirely unless the user opts in |
| ECR / ECR Public | Only with `--with-trivy` | Read-only image pulls for CVE scanning. No other registry is ever contacted: an image from `docker.io` or `ghcr.io` is filtered out rather than scanned |
| Slack/Teams webhook | K8s worker only | NEW/RESOLVED finding alert text |

No vendor endpoint exists; the version check is a static GitHub releases fetch behind the opt-in flag `--check-updates`.

## §5 Entitlement model

There is no open-core split and no reduced free tier: one product, every capability in every build.

**Currently free.** `entitle.FreeForNow` is `true`, so every production surface resolves with `Options.Free` set and an install with no usable token reports state `free`: every feature, `days_left` 0, no `trial_started`/`trial_ends`. On that path the trial clock is neither read nor written. An install that ran an older, paid build and holds a trial row that ran out works again, because a stale clock is never consulted; and no countdown is started that would surprise anyone the day pricing returns. A token that verifies still wins and still reports `licensed`, which is harmless — it grants the same everything. A token that fails to verify still sets `Status.Problem`, so the user is told their paste did not take. No gate below refuses anything while the constant is `true`.

**The dormant paid model.** Everything from here to the end of this section describes the model that returns by setting `entitle.FreeForNow` to `false`; nothing else has to be rebuilt to restore it. It is kept rather than deleted so that switching it back on is a reviewed one-line change instead of a reimplementation. A 30-day trial that a license key replaces:

| | |
|---|---|
| Trial | 30 days from first use. Everything included, no card, no account, nothing to cancel |
| License | An Ed25519-signed token verified offline, public key embedded in the binary |

`internal/entitle` resolves the two into one `Status` — `licensed`, `trial` or `expired`, or `free` while the constant is set — and every surface renders that same struct. Resolution order is fixed: a token that verifies and has not expired wins outright and the trial clock is never even read, so a paying customer can never be shown trial wording. A token that is present but unusable (malformed, bad signature, expired, or a development build with no public key to check it against) falls through to `free` or the trial and reports why in `Status.Problem` — a trial quietly running behind a token the user believes is installed is the one state they must be told about, and the console shows both facts at once.

**Gated.** Work that costs money to produce needs a verified license or unexpired trial time. On the HTTP API each of these answers **402 Payment Required** and changes nothing:

| Capability | Surface |
|---|---|
| Scanning an account | `osprey scan aws`, `POST /api/scans` |
| Correlating imported Prowler/Trivy output | `osprey import` |
| The scheduled worker, and the autopilot it drives | `osprey worker` |
| Any call to a model | `osprey ai review`, `POST /api/scans/{id}/review`, `POST /api/ai/chat`, `PUT /api/ai/autopilot` when the patch enables it |
| Provisioning an engine from the console | `POST /api/tools/{name}/install`; the CLI's `osprey tools install` is not gated |

**Never gated.** Locking someone out of data they already collected is ransom, not licensing, so an expired trial keeps every read: re-rendering a recorded scan (`osprey report`), `osprey rules`, `config`, `license`, `version`, `onboard`, serving the console (`osprey serve`, `osprey app`), and **every** GET on the API. After the trial ends the console still opens, still lists scans, and still renders their combinations and attack paths; starting a new scan is what stops.

**The trial clock.** First use writes one RFC3339 UTC timestamp into the `meta` table (§3.1) under `trial_started_at`. Only `entitle.Begin`, called by the four gated commands, ever writes it, so the 30 days start at the first scan, import, worker run or AI review — not at install, and not when the console is opened. Every read-only surface calls `entitle.Resolve` instead, which reports the state and never starts a trial: `osprey license` and `GET /api/license` can be run any number of times without spending a day.

**Deleting `~/.osprey/osprey.db` resets the trial.** That follows from the privacy contract rather than being an oversight: the only reliable fix is a license server to check in with, and that would falsify the [privacy contract](../README.md#the-privacy-contract) — the one claim this product cannot afford to break. A hidden marker file elsewhere on the filesystem was considered and rejected: it is defeated by the same `rm`, and a security tool that scatters undisclosed state around a user's machine has argued itself out of being trusted. Enforcement is honor-system, exactly as the signature check has always been, and the trial is documented as resettable rather than pretending otherwise.

`license.Features` still rides on a verified token and is still reported in `Status.Features`, but nothing consults it: today a license grants everything. It is kept so that a later tier can be expressed in tokens that have already been issued, instead of re-keying every customer to introduce one.
