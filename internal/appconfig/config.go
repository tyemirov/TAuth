package appconfig

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tyemirov/tauth/internal/tenants"
	"github.com/tyemirov/tauth/internal/transportsecurity"
	"gopkg.in/yaml.v3"
)

// ErrorCodeMissingConfigFile is returned when the config path is empty or unreadable.
const ErrorCodeMissingConfigFile = "config.missing_config_file"

// ErrorCodeInvalidConfigFile is returned when the config payload cannot be decoded.
const ErrorCodeInvalidConfigFile = "config.invalid_config_file"

// ErrorCodeInvalidCORSOrigin is returned when a CORS origin is malformed.
const ErrorCodeInvalidCORSOrigin = "config.cors_invalid_origin"

// ErrorCodeCORSOriginNotAllowed is returned when a CORS origin is not allowed.
const ErrorCodeCORSOriginNotAllowed = "config.cors_origin_not_allowed"

// ConfigSchemaVersion identifies the config.yaml schema version.
const ConfigSchemaVersion = "tauth.config.v12"

// DefaultListenAddr is used when listen_addr is omitted.
const DefaultListenAddr = ":8080"

// DefaultJWTIssuer is used when no issuer override is configured.
const DefaultJWTIssuer = "tauth"

// ApplicationConfig represents the parsed config.yaml payload.
type ApplicationConfig struct {
	Admin           AdminSettings         `yaml:"admin"`
	Server          ServerSettings        `yaml:"server"`
	EmailDelivery   EmailDeliverySettings `yaml:"email_delivery"`
	OAuth           FileOAuthSettings     `yaml:"oauth"`
	Tenants         []tenants.FileTenant  `yaml:"tenants,omitempty"`
	oauth           OAuthServerConfig
	transportPolicy transportsecurity.Policy
}

// ServerSettings describe server-level configuration settings.
type ServerSettings struct {
	TrustedProxyCIDRs           []string `yaml:"trusted_proxy_cidrs"`
	TrustedProxyHosts           []string `yaml:"trusted_proxy_hosts"`
	TrustedProxyLookupTimeout   string   `yaml:"trusted_proxy_lookup_timeout"`
	ListenAddr                  string   `yaml:"listen_addr"`
	DatabaseURL                 string   `yaml:"database_url"`
	TenantEncryptionKey         string   `yaml:"tenant_encryption_key"`
	EnableCORS                  YamlBool `yaml:"enable_cors"`
	CORSAllowedOrigins          []string `yaml:"cors_allowed_origins"`
	CORSAllowedOriginExceptions []string `yaml:"cors_allowed_origin_exceptions"`
	EnableTenantHeaderOverride  YamlBool `yaml:"enable_tenant_header_override"`
}

// EmailDeliverySettings name the operator's Pingwin service, which sends email for every tenant.
// Each tenant supplies only the API key of its own Pingwin tenant, which holds its SMTP relay.
type EmailDeliverySettings struct {
	ServerAddress            string `yaml:"server_address"`
	ConnectionTimeoutSeconds int    `yaml:"connection_timeout_seconds"`
	OperationTimeoutSeconds  int    `yaml:"operation_timeout_seconds"`
	// KeySetupURL optionally names the page where tenant owners create a Pingwin API key.
	KeySetupURL string `yaml:"key_setup_url"`
}

// YamlBool supports bool or string YAML values.
type YamlBool bool

// UnmarshalYAML decodes boolean values encoded as booleans or strings.
func (value *YamlBool) UnmarshalYAML(node *yaml.Node) error {
	switch node.Tag {
	case "!!bool":
		var parsed bool
		if err := node.Decode(&parsed); err != nil {
			return err
		}
		*value = YamlBool(parsed)
		return nil
	case "!!str":
		parsed, err := strconv.ParseBool(strings.TrimSpace(os.ExpandEnv(node.Value)))
		if err != nil {
			return err
		}
		*value = YamlBool(parsed)
		return nil
	default:
		var parsed bool
		if err := node.Decode(&parsed); err != nil {
			return err
		}
		*value = YamlBool(parsed)
		return nil
	}
}

// LoadConfig reads and validates a config.yaml file.
func LoadConfig(path string) (*ApplicationConfig, error) {
	payload, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(payload)
}

// LoadImportSource reads the bounded migration input, including tenant YAML.
func LoadImportSource(path string) (*ApplicationConfig, error) {
	payload, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	return ParseImportSource(payload)
}

func readConfig(path string) ([]byte, error) {
	cleanedPath := strings.TrimSpace(path)
	cleanedPath = strings.Trim(cleanedPath, `"'`)
	if cleanedPath == "" {
		return nil, fmt.Errorf("%s: config file path must be provided", ErrorCodeMissingConfigFile)
	}
	payload, readErr := os.ReadFile(cleanedPath)
	if readErr != nil {
		return nil, fmt.Errorf("%s: read %s: %w", ErrorCodeMissingConfigFile, cleanedPath, readErr)
	}
	return payload, nil
}

// ParseConfig decodes and validates one config.yaml payload.
func ParseConfig(payload []byte) (*ApplicationConfig, error) {
	var service struct {
		Admin         AdminSettings         `yaml:"admin"`
		Server        ServerSettings        `yaml:"server"`
		EmailDelivery EmailDeliverySettings `yaml:"email_delivery"`
		OAuth         FileOAuthSettings     `yaml:"oauth"`
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(payload)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&service); err != nil {
		return nil, fmt.Errorf("%s: service configuration accepts no tenant YAML: %w", ErrorCodeInvalidConfigFile, err)
	}
	return finishConfig(ApplicationConfig{Admin: service.Admin, Server: service.Server, EmailDelivery: service.EmailDelivery, OAuth: service.OAuth}, true)
}

// ParseImportSource decodes configuration for the one-off migration command. The command sends no
// email, so it validates the email_delivery block only when the source supplies one.
func ParseImportSource(payload []byte) (*ApplicationConfig, error) {
	var document ApplicationConfig
	decoder := yaml.NewDecoder(strings.NewReader(string(payload)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("%s: %s", ErrorCodeInvalidConfigFile, err.Error())
	}
	return finishConfig(document, document.EmailDelivery != (EmailDeliverySettings{}))
}

func finishConfig(document ApplicationConfig, requireEmailDelivery bool) (*ApplicationConfig, error) {
	document = expandApplicationConfigEnv(document)
	admin, err := normalizeAdmin(document.Admin)
	if err != nil {
		return nil, err
	}
	document.Admin = admin
	var lookupTimeout time.Duration
	if document.Server.TrustedProxyLookupTimeout != "" {
		lookupTimeout, err = time.ParseDuration(document.Server.TrustedProxyLookupTimeout)
		if err != nil {
			return nil, fmt.Errorf("%s: trusted_proxy_lookup_timeout: %w", ErrorCodeInvalidConfigFile, err)
		}
	}
	policy, policyErr := transportsecurity.NewPolicy(transportsecurity.ProxyConfig{
		CIDRs: document.Server.TrustedProxyCIDRs, Hosts: document.Server.TrustedProxyHosts, LookupTimeout: lookupTimeout,
	}, net.DefaultResolver)
	if policyErr != nil {
		return nil, fmt.Errorf("%s: %w", ErrorCodeInvalidConfigFile, policyErr)
	}
	document.transportPolicy = policy
	if strings.TrimSpace(document.Server.ListenAddr) == "" {
		document.Server.ListenAddr = DefaultListenAddr
	}
	if requireEmailDelivery {
		emailDelivery, err := normalizeEmailDelivery(document.EmailDelivery)
		if err != nil {
			return nil, err
		}
		document.EmailDelivery = emailDelivery
	}
	oauthConfig, oauthErr := parseOAuthServerConfig(document.OAuth)
	if oauthErr != nil {
		return nil, oauthErr
	}
	document.oauth = oauthConfig
	return &document, nil
}

// TenantDocument returns the tenants subsection as a document.
func (config ApplicationConfig) TenantDocument() tenants.FileDocument {
	return tenants.FileDocument{Tenants: config.Tenants}
}

// OAuthServer returns the validated OAuth authorization-server configuration.
func (config ApplicationConfig) OAuthServer() OAuthServerConfig {
	return config.oauth.clone()
}

// TransportPolicy returns the validated server transport policy.
func (config ApplicationConfig) TransportPolicy() transportsecurity.Policy {
	return config.transportPolicy
}

func expandApplicationConfigEnv(config ApplicationConfig) ApplicationConfig {
	var proxyCIDRs []string
	for _, raw := range config.Server.TrustedProxyCIDRs {
		expanded := os.ExpandEnv(raw)
		if strings.TrimSpace(expanded) == "" {
			continue
		}
		for _, cidr := range strings.Split(expanded, ",") {
			proxyCIDRs = append(proxyCIDRs, strings.TrimSpace(cidr))
		}
	}
	config.Server.TrustedProxyCIDRs = proxyCIDRs
	var proxyHosts []string
	for _, raw := range config.Server.TrustedProxyHosts {
		expanded := os.ExpandEnv(raw)
		if strings.TrimSpace(expanded) == "" {
			continue
		}
		for _, hostname := range strings.Split(expanded, ",") {
			proxyHosts = append(proxyHosts, strings.TrimSpace(hostname))
		}
	}
	config.Server.TrustedProxyHosts = proxyHosts
	config.Server.TrustedProxyLookupTimeout = os.ExpandEnv(config.Server.TrustedProxyLookupTimeout)
	config.Admin.Emails = expandEnvSlice(config.Admin.Emails)
	config.Server.ListenAddr = os.ExpandEnv(config.Server.ListenAddr)
	config.Server.DatabaseURL = os.ExpandEnv(config.Server.DatabaseURL)
	config.Server.TenantEncryptionKey = os.ExpandEnv(config.Server.TenantEncryptionKey)
	config.Server.CORSAllowedOrigins = expandEnvSlice(config.Server.CORSAllowedOrigins)
	config.Server.CORSAllowedOriginExceptions = expandEnvSlice(config.Server.CORSAllowedOriginExceptions)
	config.EmailDelivery.ServerAddress = os.ExpandEnv(config.EmailDelivery.ServerAddress)
	config.EmailDelivery.KeySetupURL = os.ExpandEnv(config.EmailDelivery.KeySetupURL)
	config.OAuth = expandOAuthSettingsEnv(config.OAuth)
	return config
}

func expandEnvSlice(values []string) []string {
	if len(values) == 0 {
		return values
	}
	expanded := make([]string, len(values))
	for index, value := range values {
		expanded[index] = os.ExpandEnv(value)
	}
	return expanded
}

// normalizeEmailDelivery requires the operator's Pingwin address and both deadlines. The reserved
// console sends email challenges, so every service needs this block.
func normalizeEmailDelivery(settings EmailDeliverySettings) (EmailDeliverySettings, error) {
	settings.ServerAddress = strings.TrimSpace(settings.ServerAddress)
	settings.KeySetupURL = strings.TrimSpace(settings.KeySetupURL)
	host, port, err := net.SplitHostPort(settings.ServerAddress)
	if number, portErr := strconv.Atoi(port); err != nil || host == "" || portErr != nil || number < 1 || number > 65535 {
		return EmailDeliverySettings{}, fmt.Errorf("%s: email_delivery.server_address must be a host and port", ErrorCodeInvalidConfigFile)
	}
	if settings.ConnectionTimeoutSeconds <= 0 || settings.OperationTimeoutSeconds <= 0 {
		return EmailDeliverySettings{}, fmt.Errorf("%s: email_delivery timeouts must be positive seconds", ErrorCodeInvalidConfigFile)
	}
	if settings.KeySetupURL != "" {
		parsed, err := url.Parse(settings.KeySetupURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
			return EmailDeliverySettings{}, fmt.Errorf("%s: email_delivery.key_setup_url must be an https URL", ErrorCodeInvalidConfigFile)
		}
	}
	return settings, nil
}
