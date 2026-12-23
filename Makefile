# Version stamped into the binary and the JSON report (tool.version). On an
# exact tag it is the tag, as the release workflow stamps it (v0.1.0). Anywhere
# else it is BASE_VERSION plus the short commit as build metadata, for example
# 0.2.0-dev+0a067e0, with .dirty added when the tree has changes. Outside a git
# checkout it is BASE_VERSION. Override with `make build VERSION=...`.
BASE_VERSION ?= 0.2.0-dev
VERSION ?= $(shell tag=$$(git describe --tags --exact-match 2>/dev/null); \
	if [ -n "$$tag" ]; then echo "$$tag"; \
	else h=$$(git rev-parse --short HEAD 2>/dev/null); \
	  if [ -z "$$h" ]; then echo "$(BASE_VERSION)"; \
	  else d=""; git diff --quiet HEAD 2>/dev/null || d=".dirty"; echo "$(BASE_VERSION)+$$h$$d"; fi; fi)

.PHONY: build test test-policies vet fmt check clean release-dry notices demo correlate-eval

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/gpuwarden ./cmd/gpuwarden

test:
	go test ./...

vet:
	go vet ./...

fmt:
	@test -z "$$(gofmt -l cmd pkg test tools)" || (echo "run gofmt on:"; gofmt -l cmd pkg test tools; exit 1)

check: fmt vet test test-policies

# The policy tests are a module of their own: they need a CEL library that the
# tool does not. -count=1 because they read files outside their module, which
# the test cache does not watch.
test-policies:
	cd test/policies && go vet ./... && go test -count=1 ./...

clean:
	rm -rf bin out dist demo

# Scores `gpuwarden correlate` on synthetic scenarios: detection per scenario,
# false alarms per 1,000 GPU-hours, time to detection and a layer ablation.
# No cluster needed. See docs/CORRELATE.md for how to read the numbers.
correlate-eval:
	go run ./tools/correlate-eval

# Builds what the release workflow builds, from the same code (tools/release),
# into dist/: one archive per platform, SHA256SUMS and, for a version such as
# v0.1.0, the krew manifest. It does not sign or publish anything.
release-dry:
	rm -rf dist
	GOTOOLCHAIN=go1.27.5 go run ./tools/release -version "$(VERSION)" -out dist

# Rewrites THIRD_PARTY_NOTICES after go.mod changes. A test fails until the
# file matches.
notices:
	go run ./tools/release -notices

# Runs the scanner on the fixtures and on synthetic telemetry, no cluster
# needed. Findings make a scan exit 1, which is expected for the bad fixtures.
demo: build
	rm -rf demo && mkdir -p demo
	bin/gpuwarden scan --dir test/fixtures/bad --json demo/bad.json --html demo/bad.html > demo/bad.txt || true
	bin/gpuwarden scan --dir test/fixtures/good --json demo/good.json --html demo/good.html > demo/good.txt || true
	bin/gpuwarden scan --slurm-dir test/fixtures/slurm/bad --json demo/slurm-bad.json --html demo/slurm-bad.html > demo/slurm-bad.txt || true
	bin/gpuwarden scan --slurm-dir test/fixtures/slurm/good --json demo/slurm-good.json > demo/slurm-good.txt || true
	go run ./tools/synth -out demo/telemetry.jsonl
	bin/gpuwarden anomaly --in demo/telemetry.jsonl --format text > demo/anomaly.txt || true
	go run ./tools/synth -scenario s2-obvious -seed 1 -dir demo/correlate
	bin/gpuwarden correlate --telemetry demo/correlate/telemetry.jsonl --sacct demo/correlate/sacct.txt \
		--flows demo/correlate/flows.jsonl --platform-tenants monitoring --slurm-nodes 'slurm-node-[0-1]' > demo/correlate.txt || true
	@echo
	@echo "Demo outputs are in demo/:"
	@ls -1 demo | sed 's|^|  demo/|'
	@echo "Open demo/bad.html or demo/slurm-bad.html in a browser."
