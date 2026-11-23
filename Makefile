# Checks, as run locally and in CI. Reports land in reports/:
#   unit.xml, e2e.xml  JUnit (one case per test / e2e check)
#   coverage.txt       go tool cover -func output; the total is its last line
#   bench.md           bench results as a Markdown table

REPORTS := reports
GEN     := $(REPORTS)/generated
OVERLAY := $(REPORTS)/overlay

.PHONY: all check fmt lint shellcheck test e2e bench clean

all: check test

check: fmt lint shellcheck

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt: not formatted:"; echo "$$out"; exit 1; fi

lint:
	go vet ./...
	golangci-lint run ./...

# The lab scripts, and the scripts overlay generates (the product's interface)
# for every node in each transport of the lab declarations.
shellcheck: $(OVERLAY)
	shellcheck -S warning lab/*.sh
	rm -rf $(GEN)
	for mode in routed wireguard byo; do \
	  case $$mode in \
	    byo) sed -E '/^transport:/,/^$$/ s/^(  mode: )[a-z]+(.*)$$/\1wireguard\2\n  link: wg0/' testdata/lab/decl.yml ;; \
	    *)   sed -E "/^transport:/,/^$$/ s/^(  mode: )[a-z]+/\1$$mode/" testdata/lab/decl.yml ;; \
	  esac >$(REPORTS)/decl-$$mode.yml; \
	  for n in n1 n2 n3; do \
	    $(OVERLAY) compile -d $(REPORTS)/decl-$$mode.yml -f testdata/lab/facts.yml -n $$n \
	      -o $(GEN)/$$mode/$$n 2>/dev/null || exit 1; \
	  done; \
	done
	shellcheck -S warning -s sh $(GEN)/*/*/etc/wlnet/apply $(GEN)/*/*/etc/wlnet/watch

$(OVERLAY): $(shell find cmd internal -name '*.go') go.mod
	@mkdir -p $(REPORTS)
	go build -o $@ ./cmd/wlnet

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

bench:
	@mkdir -p $(REPORTS)
	BENCH_MD=$(REPORTS)/bench.md lab/bench.sh

clean:
	rm -rf $(REPORTS)
