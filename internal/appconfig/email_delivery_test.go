package appconfig

import (
	"strings"
	"testing"
)

// testEmailDeliveryYAML names the fixture Pingwin service in service YAML.
const testEmailDeliveryYAML = "email_delivery:\n  server_address: localhost:50051\n  connection_timeout_seconds: 1\n  operation_timeout_seconds: 1\n"

func TestServiceConfigRequiresOperatorEmailDelivery(t *testing.T) {
	t.Setenv("TAUTH_TEST_PINGWIN_ADDRESS", "pingwin-grpc:50051")
	config, err := ParseConfig([]byte("email_delivery:\n  server_address: ${TAUTH_TEST_PINGWIN_ADDRESS}\n  connection_timeout_seconds: 3\n  operation_timeout_seconds: 5\n  key_setup_url: https://pingwin.example.test/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if config.EmailDelivery != (EmailDeliverySettings{ServerAddress: "pingwin-grpc:50051", ConnectionTimeoutSeconds: 3, OperationTimeoutSeconds: 5, KeySetupURL: "https://pingwin.example.test/"}) {
		t.Fatalf("email delivery = %#v", config.EmailDelivery)
	}
	for name, payload := range map[string]string{
		"absent":               "server:\n  listen_addr: :8080\n",
		"address without port": "email_delivery:\n  server_address: pingwin-grpc\n  connection_timeout_seconds: 1\n  operation_timeout_seconds: 1\n",
		"address without host": "email_delivery:\n  server_address: \":50051\"\n  connection_timeout_seconds: 1\n  operation_timeout_seconds: 1\n",
		"named port":           "email_delivery:\n  server_address: pingwin-grpc:grpc\n  connection_timeout_seconds: 1\n  operation_timeout_seconds: 1\n",
		"connection deadline":  "email_delivery:\n  server_address: pingwin-grpc:50051\n  operation_timeout_seconds: 1\n",
		"operation deadline":   "email_delivery:\n  server_address: pingwin-grpc:50051\n  connection_timeout_seconds: 1\n",
		"plain setup page":     testEmailDeliveryYAML + "  key_setup_url: http://pingwin.example.test/\n",
		"unknown field":        testEmailDeliveryYAML + "  api_key: shared\n",
		"removed proxy trust":  "server:\n  trusted_proxy_hosts: [caddy]\n" + testEmailDeliveryYAML,
	} {
		if _, err := ParseConfig([]byte(payload)); err == nil || !strings.HasPrefix(err.Error(), ErrorCodeInvalidConfigFile) {
			t.Fatalf("%s: error = %v", name, err)
		}
	}
}

func TestImportSourceValidatesSuppliedEmailDelivery(t *testing.T) {
	if _, err := ParseImportSource([]byte("server:\n  listen_addr: :8080\n")); err != nil {
		t.Fatalf("import source without email delivery: %v", err)
	}
	if _, err := ParseImportSource([]byte("email_delivery:\n  server_address: pingwin-grpc:50051\n")); err == nil {
		t.Fatal("import source accepted an incomplete email delivery block")
	}
}
