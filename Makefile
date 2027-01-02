SHELL := /bin/bash
.DEFAULT_GOAL := ci

GO ?= go
STATICCHECK ?= staticcheck
INEFFASSIGN ?= ineffassign
GO_TAGS ?= nodynamic,webp_encoder
GO_TEST_FLAGS ?=

# Installs the Chrome version that the locked Puppeteer package requires. An installed version needs no download.
.PHONY: install-browser
install-browser:
	npm exec --no -- puppeteer browsers install chrome

.PHONY: test-local-lifecycle
test-local-lifecycle: install-browser
	bash tests/local-lifecycle.sh

.PHONY: ci format lint test-go test-js test-empty-tenant-bootstrap-runtime test-oauth-provider-bootstrap-runtime

ci: format lint test-go test-test-fixture-runtime test-js verify-js test-console-browser test-console-pages test-installed-gateway test-empty-tenant-bootstrap-runtime test-oauth-provider-bootstrap-runtime test-local-lifecycle test-managed-proxy-trust

.PHONY: test-proxy-trust test-managed-proxy-trust
test-proxy-trust:
	$(GO) test ./cmd/server ./internal/appconfig ./internal/authkit ./internal/oauthserver ./internal/transportsecurity -run 'TestManagedServiceConfigTrustedProxy|TestManagedProxy|TestTransportPolicy|TestProxyHost|TestPolicy|TestCredential.*Transport|TestOAuthCredentialRoutesRejectForgedTransport' -count=1

test-managed-proxy-trust:
	bash tests/managed-proxy-trust.sh

.PHONY: up down
up down:
	bash local/stack.sh $@

format: format-test-fixture
	$(GO) fmt ./...

lint: lint-test-fixture
	@command -v $(STATICCHECK) >/dev/null 2>&1 || { echo 'staticcheck is required (install via `go install honnef.co/go/tools/cmd/staticcheck@latest`)'; exit 1; }
	@command -v $(INEFFASSIGN) >/dev/null 2>&1 || { echo 'ineffassign is required (install via `go install github.com/gordonklaus/ineffassign@latest`)'; exit 1; }
	$(GO) vet -tags $(GO_TAGS) ./...
	$(STATICCHECK) -tags $(GO_TAGS) ./...
	$(INEFFASSIGN) ./...

test-go: install-browser
	$(GO) test $(GO_TEST_FLAGS) ./...

.PHONY: test-console
test-console:
	$(GO) test ./cmd/server -run '^TestConsole' -count=1
	$(GO) test ./internal/controlplane -count=1

.PHONY: test-database-fixture
test-database-fixture:
	$(GO) test ./cmd/server -run '^TestDatabaseFixture$$' -count=1

.PHONY: test-oauth-metadata
test-oauth-metadata:
	$(GO) test -race ./internal/oauthserver -run 'TestMetadata' -count=1

.PHONY: test-oauth-login test-oauth-login-go test-oauth-login-browser
test-oauth-login: test-oauth-login-go test-oauth-login-browser

test-oauth-login-go:
	$(GO) test ./internal/oauthserver -run '^TestAuthorizationServerBrowserPKCERefreshAndRevocation$$' -count=1

.PHONY: test-oauth-consent
test-oauth-consent:
	$(GO) test -race ./internal/oauthserver -run '^TestOAuthConsent' -count=1

test-oauth-login-browser: install-browser
	node --test tests/oauth-authorization.browser.test.js

# Runs the released LLM Proxy with its production configuration and authorizes the resource that it advertises.
LLM_PROXY_VERSION ?= latest
.PHONY: test-llm-proxy-release
test-llm-proxy-release:
	LLM_PROXY_VERSION="$(LLM_PROXY_VERSION)" $(GO) test -tags llm_proxy_release ./cmd/server -run '^TestConsoleLLMProxyReleaseResource$$' -count=1

# Checks deployed MCP endpoints against the deployed TAuth tenants without credentials.
MCP_ENDPOINTS ?= https://llm-proxy-api.mprlab.com/mcp
.PHONY: test-live-mcp-oauth
test-live-mcp-oauth:
	MCP_ENDPOINTS="$(MCP_ENDPOINTS)" $(GO) test -tags live ./tests -run '^TestLiveMCPAuthorizationReachesLogin$$' -count=1 -v

.PHONY: test-oauth-validator
test-oauth-validator:
	$(GO) test -race ./pkg/oauthvalidator -count=1

.PHONY: test-github-http test-github-config test-github-oauth test-github-browser

test-github-http:
	$(GO) test -race ./internal/authkit -run GitHub -count=1

test-github-config:
	$(GO) test ./internal/tenants ./internal/appconfig ./internal/doctor ./internal/preflight ./internal/deploymentconfig ./cmd/server -run GitHub -count=1

test-github-oauth:
	$(GO) test ./internal/oauthserver ./pkg/oauthvalidator -run GitHub -count=1

test-github-browser: install-browser
	node --test tests/github*.test.js

.PHONY: test-apple-oauth test-apple-oauth-browser test-apple-oauth-browser-server
test-apple-oauth:
	$(GO) test -race ./internal/authkit ./internal/oauthserver -run Apple -count=1

test-apple-oauth-browser: install-browser
	node --test tests/apple-oauth.browser.test.js

test-apple-oauth-browser-server:
	$(GO) test ./internal/oauthserver -run '^TestAppleOAuthBrowserFixture$$' -count=1 -timeout=5m -v

.PHONY: test-github-browser-server test-github-oauth-browser-server
test-github-oauth-browser-server:
	$(GO) test ./internal/oauthserver -run '^TestGitHubOAuthBrowserFixture$$' -count=1 -timeout=5m -v

test-github-browser-server:
	$(GO) test ./internal/authkit -run '^TestGitHubBrowserFixture$$' -count=1 -timeout=5m -v

test-js: install-browser
	npm test

.PHONY: verify-js
verify-js:
	npm run verify

.PHONY: test-installed-gateway
test-installed-gateway:
	bash tests/installed-gateway.sh

test-empty-tenant-bootstrap-runtime:
	bash tests/empty-tenant-bootstrap-runtime.sh

test-oauth-provider-bootstrap-runtime:
	bash tests/oauth-provider-bootstrap-runtime.sh

FWD_EXECUTABLE ?= fwd

.PHONY: deploy

.PHONY: validate
validate:
	@"$(FWD_EXECUTABLE)" app-validate --app-root "$(CURDIR)" </dev/null

deploy:
	@application_root="$$(git rev-parse --show-toplevel)"; \
	exec "$(FWD_EXECUTABLE)" deploy --app-root "$${application_root}"

.PHONY: test-apple-callback-cors
test-apple-callback-cors:
	$(GO) test ./cmd/server -run '^TestRunServerAppleCallbackCORS$$' -count=1

.PHONY: test-console-browser
test-console-browser: install-browser
	TAUTH_CONSOLE_BROWSER=1 $(GO) test ./cmd/server -run '^TestConsole(BrowserWorkspace|OwnerSignInBrowser)$$' -count=1 -v

.PHONY: format-console test-console-pages
format-console:
	npx --yes prettier@3.6.2 --write web/app/*.js web/app/index.html web/app/workspace.css tests/console-workspace.browser.cjs

test-console-pages:
	bash tests/console-pages.sh

.PHONY: run-tenant-app
run-tenant-app:
	$(GO) run ./examples/tenant-app

.PHONY: test-customer-app
test-customer-app:
	$(GO) test ./internal/customerapp -count=1

.PHONY: test-application-subject
test-application-subject:
	$(GO) test ./internal/authkit -run ApplicationSubject -count=1 -v

.PHONY: test-authkit
test-authkit: install-browser
	$(GO) test ./internal/authkit -count=1

.PHONY: format-application-subject
format-application-subject:
	$(GO) fmt ./internal/authkit ./internal/web
	gofmt -w cmd/server/main.go

TEST_FIXTURE_OUTPUT ?= .cache/tauth-test-fixture
.PHONY: test-repository-contract
test-repository-contract:
	$(GO) test ./tests -run '^TestRepository(OwnsVersionlessApplicationResources|DelegatesOnlyDeploy)$$' -count=1

.PHONY: build-test-fixture test-test-fixture test-test-fixture-cli
build-test-fixture:
	mkdir -p "$(dir $(TEST_FIXTURE_OUTPUT))"
	CGO_ENABLED=0 $(GO) build -tags tauth_testfixture -o "$(TEST_FIXTURE_OUTPUT)" ./cmd/testfixture

test-test-fixture-cli:
	$(GO) test ./tests/testfixture -count=1 -v

test-test-fixture: test-test-fixture-cli test-test-fixture-runtime

.PHONY: test-test-fixture-runtime
test-test-fixture-runtime:
	bash tests/test-fixture-runtime.sh

.PHONY: format-test-fixture lint-test-fixture
format-test-fixture:
	GOFLAGS="-tags=tauth_testfixture" $(GO) fmt ./cmd/testfixture ./tests/testfixture

lint-test-fixture:
	$(GO) vet -tags "$(GO_TAGS),tauth_testfixture" ./cmd/testfixture
	$(STATICCHECK) -tags "$(GO_TAGS),tauth_testfixture" ./cmd/testfixture
	GOFLAGS="-tags=$(GO_TAGS),tauth_testfixture" $(INEFFASSIGN) ./cmd/testfixture
