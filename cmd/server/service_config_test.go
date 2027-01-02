package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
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

func TestManagedServiceManifest(t *testing.T) {
	payload, err := os.ReadFile("../../.mprlab/deploy/resources.yml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Declarations struct {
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
	for name := range environment {
		if strings.HasPrefix(name, "TAUTH_TRUSTED_PROXY_") {
			t.Fatalf("deployment supplies the removed setting %s", name)
		}
	}
	if environment["TAUTH_PINGWIN_ADDRESS"] != "capability:pingwin.grpc" || !strings.HasPrefix(environment["TAUTH_PINGWIN_KEY_SETUP_URL"], "https://") {
		t.Fatal("deployment does not supply the operator Pingwin service")
	}
}
