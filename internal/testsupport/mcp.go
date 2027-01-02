package testsupport

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Production identity of LLM Proxy and of the MCP clients that connect to it.
const (
	LLMProxyTenant      = "llm-proxy"
	LLMProxyWebsite     = "https://llm-proxy.mprlab.com"
	LLMProxyOrigin      = "https://llm-proxy-api.mprlab.com"
	LLMProxyMCPResource = LLMProxyOrigin + "/mcp"
	LLMProxyScope       = "llm-proxy:use"

	ClaudeCodeClient = "https://claude.ai/oauth/claude-code-client-metadata"
	CodexClient      = "https://chatgpt.com/oauth/codex/client.json"
)

// Documents as their publishers served them on 2027-01-01.
const (
	claudeCodeDocument = `{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"application_type":"native","token_endpoint_auth_method":"none"}`
	codexDocument      = `{"client_id":"https://chatgpt.com/oauth/codex/client.json","client_uri":"https://chatgpt.com/codex","application_type":"native","redirect_uris":["http://127.0.0.1/callback","http://localhost/callback"],"token_endpoint_auth_method":"none","token_endpoint_auth_methods_supported":["none"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"client_name":"Codex","logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png"}`
)

// ClientMetadataResponses answers client metadata requests by client ID. It is the only replaced part
// of a metadata lookup, so the resolver still validates the response.
type ClientMetadataResponses map[string]string

// PublishedClientMetadata returns the documents of Claude Code and Codex.
func PublishedClientMetadata() ClientMetadataResponses {
	return ClientMetadataResponses{ClaudeCodeClient: claudeCodeDocument, CodexClient: codexDocument}
}

// RoundTrip returns the document for the requested client ID.
func (responses ClientMetadataResponses) RoundTrip(request *http.Request) (*http.Response, error) {
	document, published := responses[request.URL.String()]
	if !published {
		return nil, fmt.Errorf("testsupport.client_metadata_unpublished: %s", request.URL)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"public, max-age=300"}},
		Body:          io.NopCloser(strings.NewReader(document)),
		ContentLength: int64(len(document)), Request: request,
	}, nil
}
