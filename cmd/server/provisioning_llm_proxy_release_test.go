//go:build llm_proxy_release

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tyemirov/tauth/internal/testsupport"
	"gopkg.in/yaml.v3"
)

const llmProxyModule = "github.com/tyemirov/llm-proxy"

type protectedResource struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// TestConsoleLLMProxyReleaseResource authorizes the resource that the released LLM Proxy advertises with its own
// production configuration.
func TestConsoleLLMProxyReleaseResource(t *testing.T) {
	version := os.Getenv("LLM_PROXY_VERSION")
	if version == "" {
		t.Fatal("LLM_PROXY_VERSION is required")
	}
	metadata := runLLMProxyRelease(t, version)
	if len(metadata.ScopesSupported) != 1 || metadata.ScopesSupported[0] != testsupport.LLMProxyScope {
		t.Fatalf("LLM Proxy %s scopes: %v", version, metadata.ScopesSupported)
	}
	if len(metadata.AuthorizationServers) != 1 || metadata.AuthorizationServers[0] != "https://tauth-api.mprlab.com/"+testsupport.LLMProxyTenant {
		t.Fatalf("LLM Proxy %s authorization servers: %v", version, metadata.AuthorizationServers)
	}
	if metadata.Resource != testsupport.LLMProxyMCPResource {
		t.Fatalf("LLM Proxy %s advertises %s; the tenant fixture registers %s", version, metadata.Resource, testsupport.LLMProxyMCPResource)
	}
	withLLMProxyProvisioning(t, func(tenant *llmProxyProvisioning) {
		tenant.activate(tenant.save(1, testsupport.LLMProxyMCPResource))
		tenant.checkOAuthTarget(testsupport.LLMProxyTenant, metadata.Resource, http.StatusSeeOther)
	})
}

// runLLMProxyRelease starts the released binary and returns its protected resource metadata.
func runLLMProxyRelease(t *testing.T, version string) protectedResource {
	t.Helper()
	directory := t.TempDir()
	// The commands run outside this module, so LLM Proxy selects its own dependencies.
	run := func(environment []string, arguments ...string) []byte {
		t.Helper()
		command := exec.Command("go", arguments...)
		command.Dir, command.Env = directory, append(os.Environ(), environment...)
		var diagnostics bytes.Buffer
		command.Stderr = &diagnostics
		output, err := command.Output()
		if err != nil {
			t.Fatalf("go %v: %v\n%s", arguments, err, diagnostics.String())
		}
		return output
	}
	var module struct{ Dir, Version string }
	if err := json.Unmarshal(run(nil, "mod", "download", "-json", llmProxyModule+"@"+version), &module); err != nil {
		t.Fatal(err)
	}
	t.Logf("LLM Proxy %s", module.Version)
	run([]string{"GOBIN=" + directory}, "install", llmProxyModule+"/cmd/cli@"+module.Version)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	config := readYAML(t, filepath.Join(module.Dir, "configs/config.yml"))
	server := config["server"].(map[string]any)
	server["port"], server["asset_store_path"] = address.Port, filepath.Join(directory, "assets")
	config["payments"] = nil // Checkout needs a Paddle account and has no part in MCP authorization.
	encoded, err := yaml.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	providers, err := os.ReadFile(filepath.Join(module.Dir, "configs/providers.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"config.yml": encoded, "providers.yml": providers} {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, filepath.Join(directory, "cli"), "--config", filepath.Join(directory, "config.yml"))
	command.Dir = directory
	command.Env = append(os.Environ(), llmProxyEnvironment(t, module.Dir, directory)...)
	var diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &diagnostics, &diagnostics
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = command.Wait(); close(exited) }()
	defer func() { cancel(); <-exited }()
	deadline := time.After(30 * time.Second)
	client := http.Client{Timeout: 5 * time.Second} // A stalled response must not outlast the deadline.
	for {
		response, err := client.Get("http://" + address.String() + "/.well-known/oauth-protected-resource/mcp")
		if err == nil {
			defer response.Body.Close()
			var metadata protectedResource
			if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("LLM Proxy metadata: status %d, %v", response.StatusCode, err)
			}
			return metadata
		}
		select {
		case <-exited:
			t.Fatalf("LLM Proxy stopped:\n%s", diagnostics.String())
		case <-deadline:
			cancel()
			<-exited
			t.Fatalf("LLM Proxy did not start: %v\n%s", err, diagnostics.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// llmProxyEnvironment takes each public value from the released deployment manifest. Private inputs get fixture values.
func llmProxyEnvironment(t *testing.T, module, directory string) []string {
	t.Helper()
	environment := []string{}
	var visit func(any)
	visit = func(node any) {
		switch value := node.(type) {
		case []any:
			for _, child := range value {
				visit(child)
			}
		case map[string]any:
			name, named := value["name"].(string)
			content, literal := value["value"].(string)
			if named && literal {
				environment = append(environment, name+"="+content)
			}
			for _, child := range value {
				visit(child)
			}
		}
	}
	visit(readYAML(t, filepath.Join(module, ".mprlab/deploy/resources.yml")))
	return append(environment,
		"LLM_PROXY_MANAGEMENT_PUBLIC_ORIGIN="+testsupport.LLMProxyWebsite,
		"LLM_PROXY_MANAGEMENT_DATABASE_PATH="+filepath.Join(directory, "management.sqlite"),
		"LLM_PROXY_MANAGEMENT_ADMIN_EMAILS=[]",
		"LLM_PROXY_MANAGEMENT_GOOGLE_CLIENT_ID=fixture.apps.googleusercontent.com",
		"LLM_PROXY_MANAGEMENT_JWT_SIGNING_KEY=fixture-signing-key-at-least-32-characters",
		"LLM_PROXY_MANAGEMENT_PROVIDER_KEY_ENCRYPTION_KEY="+base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"LLM_PROXY_QUALIFICATION_BUDGET=null",
		"LLM_PROXY_MCP_INGRESS=null", // The private gateway listener needs the production container network.
	)
}

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	return document
}
