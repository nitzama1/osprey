# Working agreements for this repo

Read this before touching anything. It records decisions that are expensive to
rediscover and easy to violate by accident.

This repository is public. No credential, cloud account id, zone id, real
hostname or real scan output belongs in a tracked file, a commit message, a
pull request or a test fixture. Use the documentation account ids
(`111122223333`, `123456789012`) and reserved address ranges.

## Commit and PR style

- Conventional Commits subject; the body explains **why**, and names what was
  verified and how.
- No AI attribution or `Co-Authored-By` trailers.

## House style

The bar here is unusually high; match what is already in the tree rather than
what is typical.

- Comments explain **why**, never what, and name the consequence of the
  alternative. `internal/scanner/tools.go`, `internal/pseudonym/pseudonym.go`
  and `internal/rules/rules.go` are the reference.
- Prose is plain and specific: no marketing, no filler, no "simply", no emoji.
- Tests defend an observable contract and say in their name what breaks without
  them. The privacy tests — no ARN, account id or address reaching an LLM — are
  the ones that matter most.
- Go: wrap errors with `%w`; a message names what failed and what the caller can
  do. Avoid allocation in hot loops.
- TypeScript: no `any`; inline one-expression helpers rather than naming them.

## Architecture decisions that are settled

Do not relitigate these without saying so explicitly.

- **One local binary, no vendor backend.** There is no server to send anything
  to, and that is the product.
- **The deterministic engine is the authority.** The AI layer explains and
  ranks; it never decides what is true.
- **The model is an analyst, never a driver** (docs/03 §0). Finding text is
  attacker-influenceable, so a model that could select actions would be an
  attacker's remote control. Autonomy means scheduling.
- **Nothing identifying reaches an LLM**: HMAC pseudonyms via
  `internal/pseudonym`, salt local, mapping local.
- **Explicit flag > stored setting > built-in default**, resolved per flag with
  pflag's `Changed`.
- **Scanner engines are exec-only and pinned by digest.** No scanner code is
  linked; no scanner binary is redistributed.
- **The console bundle loads nothing external.** `web/scripts/audit-bundle.mjs`
  enforces it at build time. If it fails, reword the code — never widen the
  allowlist for cosmetics.

## Before yielding

- `gofmt -l cmd internal scripts` clean, `go vet ./...`, `go test ./...`.
- `npx tsc --noEmit` and `npm run build` in `web/` when the console changed —
  and commit `internal/web/dist`, which `go:embed` needs.
- Verify behaviour, not compilation: run the thing, drive the UI, read the
  bytes that crossed the boundary.

## Landing page

`site/` is the source of truth for https://osprey-hq.com;
`scripts/publish-site.sh` pushes it to `nitzama1/osprey-site`, which GitHub
Pages serves. Never edit the published repository directly - a change made
there is silently reverted by the next publish.

- **Screenshots are generated, never taken from a real account.**
  `go run ./scripts/demoseed --db /tmp/osprey-demo.db` writes a synthetic scan
  (account `999999999999`, invented resource names) and the console is served
  against that. Hand-redacting a real scan is one missed bucket name away from
  leaking infrastructure on the page that promises privacy.
- The page loads nothing from another origin. Check after every publish.

## The consult bubble

`internal/ai/consult` + `POST /api/ai/chat` + `web/src/views/Consult.tsx`.
Decisions worth not relitigating (full argument in docs/03 §0.1):

- **A model response can never mutate anything.** The consult package's only
  data dependency is the read-only `consult.Reports` interface, so there is no
  write method reachable from a tool - the guarantee is structural, not a
  convention. Mutations come back as labelled proposals; the browser calls the
  same endpoint a user's own button calls, after a click.
- **The tool name is an enum osprey declares.** The model emits a name, not a
  command, URL or shell string, and Go validates the arguments. `navigate`
  routes are matched against known console route shapes - the value becomes a
  location hash, so a URL parse would not be enough.
- **A `local-small` account gets no action vocabulary at all** - not in the
  schema and not in the prompt.
- **Bubble renders only when an account exists AND is enabled.** An affordance
  whose every use ends in "configure an account first" is worse than none. The
  409 the API returns and the bubble's absence must stay in agreement.
- Assistant text is rendered as plain text. It carries resource names that came
  from a scanned account, so no Markdown renderer and no `innerHTML`.

Verifying it needs no provider: point an account at an OpenAI-compatible stub
that returns the loop's schema and records every prompt. That is how the "no
ARNs left the machine" claim is checked against the wire instead of trusted.
