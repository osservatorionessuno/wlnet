# Checks, as run locally and in CI. Reports land in reports/:
#   unit.xml, e2e.xml, adversarial.xml  JUnit (one case per test / check)
#   coverage.txt       go tool cover -func output; the total is its last line
#   bench.md           bench results as a Markdown table

REPORTS := reports

.PHONY: all check fmt lint shellcheck test e2e bench clean

all: check test

check: fmt lint shellcheck

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt: not formatted:"; echo "$$out"; exit 1; fi

lint:
	go vet ./...
	golangci-lint run ./...

shellcheck:
	shellcheck -S warning lab/*.sh vmtest/*.sh

# gotestsum when installed (JUnit report), plain go test otherwise.
test:
	@mkdir -p $(REPORTS)
	if command -v gotestsum >/dev/null; then \
	  gotestsum --junitfile $(REPORTS)/unit.xml --format testname -- -race -coverprofile=$(REPORTS)/coverage.out ./...; \
	else \
	  go test -race -coverprofile=$(REPORTS)/coverage.out ./...; \
	fi
	go tool cover -func=$(REPORTS)/coverage.out >$(REPORTS)/coverage.txt
	@tail -1 $(REPORTS)/coverage.txt

# Root with a Docker daemon adds the netns_from checks (sudo make e2e).
e2e:
	@mkdir -p $(REPORTS)
	E2E_JUNIT=$(REPORTS)/e2e.xml lab/e2e.sh
	ADV_JUNIT=$(REPORTS)/adversarial.xml lab/adversarial.sh

bench:
	@mkdir -p $(REPORTS)
	BENCH_MD=$(REPORTS)/bench.md lab/bench.sh

clean:
	rm -rf $(REPORTS)
