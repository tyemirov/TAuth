package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tyemirov/tauth/internal/appconfig"
)

// managedServiceConfig holds the service settings and environment inputs of a managed deployment.
const managedServiceConfig = "../../tests/fixtures/service-config/managed.yaml"

func TestManagedServiceConfigRequiresPingwinAddress(t *testing.T) {
	for _, test := range []struct {
		name, address string
		valid         bool
	}{
		{"configured", "pingwin-grpc:50051", true},
		{"missing", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TAUTH_PINGWIN_ADDRESS", test.address)
			validate := newRootCommand()
			validate.SilenceUsage = true
			var result bytes.Buffer
			validate.SetOut(&result)
			validate.SetErr(&bytes.Buffer{})
			validate.SetArgs([]string{"validate-service-config", managedServiceConfig})
			if err := validate.Execute(); (err == nil) != test.valid {
				t.Fatalf("validate valid=%v error=%v", test.valid, err)
			}
			if accepted := strings.Contains(result.String(), `"valid":true`); accepted != test.valid {
				t.Fatalf("validation result = %q", result.String())
			}
		})
	}
}

func TestManagedServiceConfigTrustedProxyValidation(t *testing.T) {
	for _, test := range []struct {
		name, hostname, timeout string
		valid, trusted          bool
	}{
		{"empty", "", "", true, false},
		{"configured", "localhost", "1s", true, true},
		{"managed name absent locally", "mprlab-caddy", "1s", true, false},
		{"malformed", "https://localhost", "1s", false, false},
		{"literal address", "127.0.0.1", "1s", false, false},
		{"timeout missing", "localhost", "", false, false},
		{"timeout invalid", "localhost", "invalid", false, false},
		{"timeout zero", "localhost", "0s", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TAUTH_TRUSTED_PROXY_HOSTS", test.hostname)
			t.Setenv("TAUTH_TRUSTED_PROXY_LOOKUP_TIMEOUT", test.timeout)
			t.Setenv("TAUTH_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
			t.Setenv("TAUTH_PINGWIN_ADDRESS", "pingwin-grpc:50051")
			t.Setenv("TAUTH_PINGWIN_KEY_SETUP_URL", "https://pingwin.example.test/")
			validate := newRootCommand()
			var result bytes.Buffer
			validate.SetOut(&result)
			validate.SetErr(&result)
			validate.SetArgs([]string{"validate-service-config", managedServiceConfig})
			err := validate.Execute()
			if (err == nil) != test.valid {
				t.Fatalf("validate valid=%v error=%v", test.valid, err)
			}
			if !test.valid {
				return
			}
			config, err := appconfig.LoadConfig(managedServiceConfig)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest("POST", "http://auth.example/auth/password/login", nil)
			request.RemoteAddr = "127.0.0.1:12345"
			request.Header.Set("X-Forwarded-Proto", "https")
			if secure := config.TransportPolicy().IsHTTPS(request); secure != test.trusted {
				t.Fatalf("trusted peer=%v want=%v", secure, test.trusted)
			}
		})
	}
}

func TestManagedProxyTrustManifest(t *testing.T) {
	payload, err := os.ReadFile("../../.mprlab/deploy/resources.yml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Declarations struct {
			Environment struct {
				PrivateInputs []struct {
					Variable string `yaml:"variable"`
				} `yaml:"private_inputs"`
			} `yaml:"environment"`
			Targets struct {
				DockerCompose struct {
					Projects []struct {
						ID       string `yaml:"id"`
						Services []struct {
							ID          string `yaml:"id"`
							Environment []struct {
								Name       string `yaml:"name"`
								Value      string `yaml:"value"`
								Capability string `yaml:"capability"`
							} `yaml:"environment"`
						} `yaml:"services"`
					} `yaml:"projects"`
				} `yaml:"docker_compose"`
			} `yaml:"targets"`
		} `yaml:"mprlab_resources"`
	}
	if err := yaml.Unmarshal(payload, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, input := range manifest.Declarations.Environment.PrivateInputs {
		if input.Variable == "TAUTH_TRUSTED_PROXY_CIDRS" || input.Variable == "TAUTH_TRUSTED_PROXY_HOSTS" {
			t.Fatal("proxy trust still requires a private operator input")
		}
	}
	environment := map[string]string{}
	for _, project := range manifest.Declarations.Targets.DockerCompose.Projects {
		for _, service := range project.Services {
			if project.ID == "runtime" && service.ID == "tauth-api" {
				for _, assignment := range service.Environment {
					environment[assignment.Name] = assignment.Value
					if assignment.Capability != "" {
						environment[assignment.Name] = "capability:" + assignment.Capability
					}
				}
			}
		}
	}
	if environment["TAUTH_TRUSTED_PROXY_HOSTS"] != "caddy" || environment["TAUTH_TRUSTED_PROXY_LOOKUP_TIMEOUT"] != "1s" {
		t.Fatal("deployment does not configure managed proxy identity and bounded resolution")
	}
	if _, exists := environment["TAUTH_TRUSTED_PROXY_CIDRS"]; exists {
		t.Fatal("managed deployment still supplies manual CIDRs")
	}
	if environment["TAUTH_PINGWIN_ADDRESS"] != "capability:pingwin.grpc" || !strings.HasPrefix(environment["TAUTH_PINGWIN_KEY_SETUP_URL"], "https://") {
		t.Fatal("deployment does not supply the operator Pingwin service")
	}
}
