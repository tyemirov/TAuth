package controlplane

import (
	"slices"
	"strings"

	"github.com/tyemirov/tauth/internal/tenants"
)

// oauthProviderPatch changes the resources, such as MCP endpoints, that a tenant authorizes.
// Registered clients and backend credentials have no field, so no request can read or replace them.
type oauthProviderPatch struct {
	Enabled                      *bool                    `json:"enabled"`
	AccessTokenTTL               *string                  `json:"access_token_ttl"`
	RefreshTokenTTL              *string                  `json:"refresh_token_ttl"`
	ConsentTTL                   *string                  `json:"consent_ttl"`
	AllowClientMetadataDocuments *bool                    `json:"allow_client_metadata_documents"`
	Resources                    *[]oauthResourceSettings `json:"resources"`
}

type oauthResourceSettings struct {
	Identifier  string               `json:"identifier"`
	DisplayName string               `json:"display_name"`
	Scopes      []oauthScopeSettings `json:"scopes"`
}

// oauthScopeSettings converts directly to and from tenants.FileOAuthScope.
type oauthScopeSettings struct {
	IdentityProviders []string `json:"identity_providers,omitempty"`
	Identifier        string   `json:"identifier"`
	DisplayName       string   `json:"display_name"`
	Description       string   `json:"description"`
}

type oauthProviderView struct {
	Enabled                      bool                `json:"enabled"`
	AccessTokenTTL               string              `json:"access_token_ttl"`
	RefreshTokenTTL              string              `json:"refresh_token_ttl"`
	ConsentTTL                   string              `json:"consent_ttl"`
	AllowClientMetadataDocuments bool                `json:"allow_client_metadata_documents"`
	Resources                    []oauthResourceView `json:"resources"`
	ClientIDs                    []string            `json:"client_ids"`
}

type oauthResourceView struct {
	oauthResourceSettings
	GitHubCredentialsKeyConfigured bool `json:"github_credentials_key_configured"`
}

func publicOAuth(stored tenants.FileOAuthAuthorization) oauthProviderView {
	view := oauthProviderView{
		Enabled:        bool(stored.Enabled),
		AccessTokenTTL: stored.AccessTokenTTL, RefreshTokenTTL: stored.RefreshTokenTTL, ConsentTTL: stored.ConsentTTL,
		AllowClientMetadataDocuments: bool(stored.AllowClientMetadataDocuments),
		Resources:                    make([]oauthResourceView, 0, len(stored.Resources)),
		ClientIDs:                    make([]string, 0, len(stored.Clients)),
	}
	for _, resource := range stored.Resources {
		scopes := make([]oauthScopeSettings, 0, len(resource.Scopes))
		for _, scope := range resource.Scopes {
			scopes = append(scopes, oauthScopeSettings(scope))
		}
		view.Resources = append(view.Resources, oauthResourceView{
			oauthResourceSettings:          oauthResourceSettings{Identifier: resource.Identifier, DisplayName: resource.DisplayName, Scopes: scopes},
			GitHubCredentialsKeyConfigured: resource.GitHubCredentialsKey != "",
		})
	}
	for _, client := range stored.Clients {
		view.ClientIDs = append(view.ClientIDs, client.ID)
	}
	return view
}

// apply changes the supplied settings. Disabling removes every setting except the registered
// clients, so tenant validation rejects it while a client remains.
func (patch oauthProviderPatch) apply(stored *tenants.FileOAuthAuthorization) {
	if patch.Enabled != nil {
		if *patch.Enabled {
			stored.Enabled = true
		} else {
			*stored = tenants.FileOAuthAuthorization{Clients: stored.Clients}
		}
	}
	for _, field := range []struct {
		input  *string
		target *string
	}{{patch.AccessTokenTTL, &stored.AccessTokenTTL}, {patch.RefreshTokenTTL, &stored.RefreshTokenTTL}, {patch.ConsentTTL, &stored.ConsentTTL}} {
		if field.input != nil {
			*field.target = strings.TrimSpace(*field.input)
		}
	}
	if patch.AllowClientMetadataDocuments != nil {
		stored.AllowClientMetadataDocuments = false
		if *patch.AllowClientMetadataDocuments {
			stored.AllowClientMetadataDocuments = true
		}
	}
	if patch.Resources != nil {
		stored.Resources = replaceOAuthResources(stored.Resources, *patch.Resources)
	}
}

// replaceOAuthResources keeps the backend credential of each resource that remains.
func replaceOAuthResources(stored []tenants.FileOAuthResource, supplied []oauthResourceSettings) []tenants.FileOAuthResource {
	credentials := make(map[string]string, len(stored))
	for _, resource := range stored {
		credentials[strings.TrimSpace(resource.Identifier)] = resource.GitHubCredentialsKey
	}
	resources := make([]tenants.FileOAuthResource, 0, len(supplied))
	for _, resource := range supplied {
		identifier := strings.TrimSpace(resource.Identifier)
		scopes := make([]tenants.FileOAuthScope, 0, len(resource.Scopes))
		for _, scope := range resource.Scopes {
			scopes = append(scopes, tenants.FileOAuthScope(scope))
		}
		resources = append(resources, tenants.FileOAuthResource{
			GitHubCredentialsKey: credentials[identifier], Identifier: identifier, DisplayName: resource.DisplayName, Scopes: scopes,
		})
	}
	return resources
}

// requiresGitHubIdentity reports whether a scope needs a GitHub identity. Without GitHub sign-in,
// the OAuth server denies each authorization for that scope.
func requiresGitHubIdentity(stored tenants.FileOAuthAuthorization) bool {
	return slices.ContainsFunc(stored.Resources, func(resource tenants.FileOAuthResource) bool {
		return slices.ContainsFunc(resource.Scopes, func(scope tenants.FileOAuthScope) bool {
			return slices.Contains(scope.IdentityProviders, tenants.GitHubProvider)
		})
	})
}

// comparableOAuth gives empty optional collections one form, so an unchanged request creates no revision.
func comparableOAuth(stored tenants.FileOAuthAuthorization) tenants.FileOAuthAuthorization {
	resources := make([]tenants.FileOAuthResource, 0, len(stored.Resources))
	for _, resource := range stored.Resources {
		scopes := make([]tenants.FileOAuthScope, 0, len(resource.Scopes))
		for _, scope := range resource.Scopes {
			scope.IdentityProviders = append([]string{}, scope.IdentityProviders...)
			scopes = append(scopes, scope)
		}
		resource.Scopes = scopes
		resources = append(resources, resource)
	}
	stored.Resources = resources
	return stored
}
