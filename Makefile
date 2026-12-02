# Checks, as run locally and in CI. Reports land in reports/:
#   unit.xml, e2e.xml  JUnit of make test and make e2e (with gotestsum)
#   coverage.txt       go tool cover -func output; the total is its last line
#   bench.md           bench results as a Markdown table

REPORTS := reports

.PHONY: all check fmt lint shellcheck test e2e bench clean

all: check test

check: fmt lint shellcheck

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt: not formatted:"; echo "$$out"; exit 1; fi

lint:
	go vet -tags e2e ./...
	golangci-lint run --build-tags e2e ./...

shellcheck:
	shellcheck -S warning vmtest/*.sh

# gotestsum when installed (JUnit report), plain go test otherwise. The
# e2e harness's own tests run with e2e, out of wlnet's coverage.
test:
	@mkdir -p $(REPORTS)
	if command -v gotestsum >/dev/null; then \
	  gotestsum --junitfile $(REPORTS)/unit.xml --format testname -- -race -coverprofile=$(REPORTS)/coverage.out $$(go list ./... | grep -v /e2e/); \
	else \
	  go test -race -coverprofile=$(REPORTS)/coverage.out $$(go list ./... | grep -v /e2e/); \
	fi
	go tool cover -func=$(REPORTS)/coverage.out >$(REPORTS)/coverage.txt
	@tail -1 $(REPORTS)/coverage.txt

# As root, E2E_DOCKER=1 also adopts a real Docker container's namespace
# (sudo env "PATH=$PATH" E2E_DOCKER=1 make e2e).
e2e:
	@mkdir -p $(REPORTS)
	if command -v gotestsum >/dev/null; then \
	  gotestsum --junitfile $(REPORTS)/e2e.xml --format testname -- -tags e2e -count=1 ./e2e/...; \
	else \
	  echo "gotestsum not installed: no e2e.xml"; \
	  go test -tags e2e -count=1 ./e2e/...; \
	fi

# What the identity layer and policy cost (DUR, REPS: seconds per run,
# runs per cell).
bench:
	@mkdir -p $(REPORTS)
	E2E_BENCH=1 BENCH_MD=$(abspath $(REPORTS))/bench.md go test -tags e2e -count=1 -run TestBench -v -timeout 0 ./e2e/

clean:
	rm -rf $(REPORTS)
