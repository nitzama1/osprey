# 03 — AI / LLM Strategy

Osprey's AI layer explains, prioritizes, and hypothesizes on top of the deterministic engine — it never replaces it, and it never sees raw cloud configs. Users bring their own key (OpenAI/Anthropic) or run fully local via Ollama; with `--no-llm` the product remains fully usable on deterministic output alone.

**Decisions in this document**

- **The model is an analyst, never a driver** (§0). It reads and describes; osprey decides and acts.
- The console's consult bubble (§0.1) may read the local database and propose operations; every mutation is carried out by the browser after a human click, never by a model response.
- One provider interface, OpenAI-compatible chat-completions shape, JSON-schema-constrained responses; adapters: OpenAI, Anthropic, Ollama, OpenRouter, and any other endpoint speaking that shape.
- Model capability tiers gate which tasks a model may perform; small local models may only summarize.
- The LLM receives pseudonymized, budget-capped attack-surface units — never raw policy JSON, account IDs, or IPs.
- Token budget: ≤8k in / ≤2k out per unit; top-20 units by deterministic severity; map-reduce; content-hash cache.
- The LLM never writes Terraform. Remediation is template-rendered HCL; the LLM fills validated parameters only.

## §0 What the model is allowed to be

**Decision: the model is an analyst, never a driver.** osprey's pipeline is fixed Go — build units, ask about each one, merge the answers, record, alert. The model's only output is JSON matching a schema this codebase declares. It selects no actions, calls no tools, and reaches nothing.

This is a security property, not a scoping choice. The units contain finding text an attacker can write: anyone who can name an S3 bucket, name an IAM role, or push an image whose CVE description they control is writing part of the prompt. A model permitted to choose what osprey does next would be a remote control that an attacker can reach from inside the data. So the system prompt states that the unit is data and that instructions found inside it are hostile content to report — and, more importantly, there is no mechanism by which a compliant *or* a subverted answer could do anything but produce text.

"Autonomy" here therefore means **scheduling**, not agency: with autopilot enabled, osprey scans, analyses and reports without anyone pressing a button. Multiple accounts can be configured; one runs the schedule.

### §0.1 The consult bubble, and why it does not break this

The console has a chat bubble, available once an AI account is configured, that
answers questions about a scan and can *operate* osprey. That sounds like the
opposite of the decision above, so the boundary is stated precisely:

| The model may | Mechanism |
|---|---|
| Read the local database | A fixed registry of read-only tools. It names one; osprey decides what that name does |
| Move the user around the console | A `navigate` action, validated against a list of known routes, applied as a location hash |
| **Propose** a scan, a review, a tool install | Returned to the browser as a labelled proposal with a confirm button |

What it still cannot do is act. There is no code path from a model response to
a mutation: `POST /api/ai/chat` executes read tools and returns; every mutating
proposal is carried out, if at all, by the browser calling the same endpoint the
user's own button clicks call, after a click. A subverted answer can therefore
waste the user's attention, and nothing else.

The tool-name enum is the load-bearing part. The model does not emit a command,
a URL, or a shell string — it emits one of a handful of names osprey declared,
plus arguments that Go validates before use. This is the same property that
makes the analyst safe (it can only fill in declared fields), extended from one
schema to a small vocabulary.

Two limits follow, as before: a `local-small` account is given no action
vocabulary at all, because a model that may only summarize has no business
proposing operations; and every identifier the bubble sends is pseudonymized on
the way out and resolved from the local database on the way back, so consulting
about a scan reveals no more to a provider than analysing one does.

Two further limits fall out of the same reasoning:

- **The deterministic severity wins.** A verdict's severity is the rule engine's, not the model's; the model may describe, rank within, and explain, but it cannot promote its own finding.
- **Tier caps confidence** (§1). A local 8B model's "high confidence" is reported as medium at best, because a small model asserting certainty borrows authority it has not earned.

## §1 Provider abstraction

One interface, OpenAI-compatible chat-completions shape with JSON-schema-constrained responses. Adapters: OpenAI, Anthropic, Ollama (`http://localhost:11434/v1`), OpenRouter (`https://openrouter.ai/api/v1`), and `openai-compatible` for anything else at a URL the user supplies.

Only Anthropic needs its own adapter; everything else is the same request shape with a different endpoint and key. **OpenRouter is a broker, and the console says so**: the prompt reaches OpenRouter and then whichever upstream serves the model named, which is two parties rather than one. Its optional `HTTP-Referer`/`X-Title` attribution headers are deliberately not sent — they would tell a broker which product is asking on behalf of a user who chose this tool so that nobody is told anything. Schema-constrained output there depends on the model: OpenRouter forwards `response_format` only to upstreams that implement it, and one that ignores it fails the client's JSON-object check with the provider's own message rather than returning prose that looks like an answer.

Capability tiers:

| Tier | Example models | Allowed tasks |
|---|---|---|
| Frontier (BYOK) | GPT/Claude current gen | Novel toxic-combo hypothesis, remediation parameter fill, prioritization narratives |
| Local large (Ollama ≥70B-class) | llama3.x 70B | Same tasks, flagged lower-confidence |
| Local small (Ollama 8B-class) | llama3.x 8B | Explanation/summarization of deterministic findings only — no hypothesis generation |

**Zero-leak mode:** `--llm ollama` keeps all inference on localhost; `--no-llm` disables the AI layer entirely, and every AI feature degrades to the deterministic engine output — the product remains fully usable.

## §2 Context-window & cost control

The pipeline, in order:

1. **Pre-filter.** The deterministic rule engine runs first: only resources participating in ≥1 finding or ≥1 privilege-escalation/exposure edge become candidates.
2. **Cluster.** Candidates are clustered into **attack-surface units** — one internet-facing entry resource + its identity edges + reachable high-value resources + attached findings.
3. **Serialize.** Each unit becomes compact JSON: pseudonymized IDs, deduplicated policy digests (not full policy JSON), severity vector. Pseudonymization: `HMAC-SHA256(local random salt, ARN)` → `res-a1b2c3`; the mapping is stored only in local SQLite; account IDs and IP addresses are always masked.
4. **Budget.** ≤8k input / ≤2k output tokens per unit. Units are ranked by deterministic severity; the top-N (default 20) are sent map-reduce style; a final reduce pass merges unit verdicts into a ranked toxic-combination list.
5. **Cache.** SHA-256 of the serialized unit → skip the LLM call if unchanged since the last scan. Keyed by (hash, model): the same unit answered by a different model is a different answer, and attributing one model's verdict to another would make the audit wrong. Entries expire after 30 days, because what a CVE means changes even when the unit's bytes do not.

**Spend control.** A trailing-30-day token budget stops an unattended loop before it empties an account, and the autopilot schedule has a floor (15 minutes) so a tight loop cannot be configured by typing a small number into a form. Every review is recorded — model, account, unit count, tokens, verdict or error — because an unattended reviewer that cannot be audited afterwards is not one to trust.

**Worked cost example.** 20 units × 10k tokens ≈ 200k tokens per full scan — at current frontier pricing, on the order of $1/scan. This number is illustrative and follows from the serialization budget above, not from live prices; the budget is the contract, the dollar figure is not.

## §2.1 What is built

Implemented: the provider adapters and tiers (§1), the unit pipeline and budgets (§2), the cache, per-account configuration in the console, on-demand review (`osprey ai review`, or the button on a scan), and the autopilot schedule inside `osprey worker`. Reviews are stored with the scan and shown beside it.

Not built: §3 below. It depends on a remediation engine — templates, `terraform validate`, PR creation — that does not exist yet, and the AI layer must not pretend to fill parameters for templates that are not there.

## §3 Deterministic remediation

**Hard rule: the LLM never writes Terraform.**

Flow:

1. Finding carries a `remediation_template_id` → resolves to a parameterized HCL template embedded in the repo, one file per remediable rule (e.g. `templates/s3_public_access_block.tf.tmpl`).
2. The LLM fills only the declared parameters, JSON-schema validated: types, enums, ARN regex.
3. Render the template.
4. `terraform validate` in an isolated temp workspace (`tofu` supported as a drop-in).
5. Re-scan the rendered HCL with `trivy config` — the fix must not introduce new findings.
6. Branch + PR via the GitHub API, with finding evidence in the PR body.

**Findings without a template:** `--experimental-ai-fixes` may be enabled; the output is a PR labeled `osprey-experimental` whose body carries a "review required — AI-drafted" banner.

**Failure paths:** `terraform validate` fails → that is a template bug; the PR is aborted and the finding is reported with manual remediation text. GitHub API 4xx → the patch is printed to stdout so the user can apply it manually.
