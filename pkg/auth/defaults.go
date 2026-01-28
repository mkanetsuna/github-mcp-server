package auth

import (
	"os"
	"path/filepath"
)

const (
	// DefaultClientID is empty - users must provide their own OAuth App credentials
	// Set via GITHUB_OAUTH_CLIENT_ID environment variable or --oauth-client-id flag
	// See .env.example for setup instructions
	DefaultClientID = ""

	// DefaultClientSecret is empty - users must provide their own OAuth App credentials
	// Set via GITHUB_OAUTH_CLIENT_SECRET environment variable or --oauth-client-secret flag
	// See .env.example for setup instructions
	DefaultClientSecret = ""

	// DefaultCallbackPort is the default port for OAuth callback
	DefaultCallbackPort = 8080
)

// GetDefaultTokenPath returns the default token storage path
func GetDefaultTokenPath() string {
	configDir := os.Getenv("XDG_CONFIG_HOME")
	if configDir == "" {
		home, _ := os.UserHomeDir()
		configDir = filepath.Join(home, ".config")
	}
	return filepath.Join(configDir, "github-mcp-server", "tokens.json")
}

// GetRequiredScopes returns OAuth scopes required for given toolsets
// This determines what permissions the OAuth token needs based on enabled features
func GetRequiredScopes(toolsets []string) []string {
	// Default scopes needed for basic functionality
	scopes := []string{"repo", "user", "read:org"}

	// Additional scopes based on toolsets
	toolsetMap := make(map[string]bool)
	for _, ts := range toolsets {
		toolsetMap[ts] = true
	}

	// Add workflow scope if actions toolset is enabled
	if toolsetMap["actions"] {
		scopes = append(scopes, "workflow")
	}

	// Add admin scopes if admin toolset is enabled
	if toolsetMap["admin"] {
		scopes = append(scopes, "admin:org", "admin:repo_hook")
	}

	return scopes
}
