PY ?= python3
HOOKS_DIR ?= $(shell git rev-parse --git-path hooks)

.PHONY: public-check tools-test hooks
public-check: ## fail on a private name, a local path, an internal host or a worklog reference; PUSH=<remote> checks git's pre-push ref lines on stdin
	$(if $(PUBLIC_DENYLIST),PUBLIC_DENYLIST='$(PUBLIC_DENYLIST)') $(PY) tools/public/public_check.py $(if $(PUSH),--pre-push $(PUSH))

tools-test: ## the gate's own tests
	$(PY) -m unittest discover -s tools/public

hooks: ## install the pre-push hook: make public-check before every push
	@mkdir -p '$(HOOKS_DIR)'
	@if [ -e '$(HOOKS_DIR)/pre-push' ] && ! cmp -s tools/public/pre-push '$(HOOKS_DIR)/pre-push'; then \
		echo "hooks: $(HOOKS_DIR)/pre-push exists and differs from tools/public/pre-push; move it away first" >&2; exit 1; fi
	install -m 755 tools/public/pre-push '$(HOOKS_DIR)/pre-push'
