package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// OAuthConfig holds OAuth App configuration
type OAuthConfig struct {
	ClientID     string
	ClientSecret string
	Scopes       []string
	RedirectURL  string
	AuthURL      string
	TokenURL     string
}

// OAuthFlow handles the authorization code flow with PKCE
type OAuthFlow struct {
	config       *OAuthConfig
	oauth2Config *oauth2.Config
}

// NewOAuthFlow creates a new OAuth flow handler
func NewOAuthFlow(config *OAuthConfig) *OAuthFlow {
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Scopes:       config.Scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:  config.AuthURL,
			TokenURL: config.TokenURL,
		},
		RedirectURL: config.RedirectURL,
	}

	return &OAuthFlow{
		config:       config,
		oauth2Config: oauth2Config,
	}
}

// StartFlow initiates the OAuth flow
// 1. Generates PKCE parameters
// 2. Starts local callback server
// 3. Opens browser to authorization URL
// 4. Waits for callback
// 5. Exchanges code for tokens
func (f *OAuthFlow) StartFlow(ctx context.Context, port int) (*Token, error) {
	// Generate PKCE parameters
	codeVerifier, codeChallenge, err := generatePKCEParams()
	if err != nil {
		return nil, fmt.Errorf("failed to generate PKCE params: %w", err)
	}

	// Generate random state for CSRF protection
	state, err := generateRandomString(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	// Start callback server
	codeChan, server, err := f.startCallbackServer(ctx, port, state)
	if err != nil {
		return nil, fmt.Errorf("failed to start callback server: %w", err)
	}
	defer server.Close()

	// Build authorization URL with PKCE
	authURL := f.oauth2Config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)

	// Open browser
	fmt.Printf("\nOpening browser for GitHub authorization...\n")
	fmt.Printf("If browser doesn't open, visit: %s\n\n", authURL)
	if err := openBrowser(authURL); err != nil {
		fmt.Printf("Failed to open browser automatically: %v\n", err)
	}

	// Wait for callback with timeout
	select {
	case code := <-codeChan:
		if code == "" {
			return nil, errors.New("authorization cancelled or failed")
		}
		// Exchange code for token
		return f.exchangeCode(ctx, code, codeVerifier)
	case <-time.After(5 * time.Minute):
		return nil, errors.New("authorization timeout after 5 minutes")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// generatePKCEParams creates PKCE code_verifier and code_challenge
func generatePKCEParams() (verifier, challenge string, err error) {
	// Generate random verifier (43-128 characters)
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(verifierBytes)

	// Generate challenge = BASE64URL(SHA256(verifier))
	h := sha256.New()
	h.Write([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h.Sum(nil))

	return verifier, challenge, nil
}

// generateRandomString generates a cryptographically secure random string
func generateRandomString(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// startCallbackServer starts local HTTP server for OAuth callback
func (f *OAuthFlow) startCallbackServer(ctx context.Context, port int, state string) (<-chan string, *http.Server, error) {
	codeChan := make(chan string, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		// Verify state
		if r.URL.Query().Get("state") != state {
			http.Error(w, "Invalid state parameter", http.StatusBadRequest)
			codeChan <- ""
			return
		}

		// Check for errors
		if errMsg := r.URL.Query().Get("error"); errMsg != "" {
			errorDesc := r.URL.Query().Get("error_description")
			http.Error(w, fmt.Sprintf("Authorization error: %s - %s", errMsg, errorDesc), http.StatusBadRequest)
			codeChan <- ""
			return
		}

		// Get authorization code
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			codeChan <- ""
			return
		}

		// Send success response
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
	<title>Authorization Successful</title>
	<style>
		body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; background: #f6f8fa; }
		.container { text-align: center; padding: 40px; background: white; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.12); }
		h1 { color: #24292e; margin-bottom: 16px; }
		p { color: #586069; }
		.checkmark { font-size: 64px; color: #28a745; }
	</style>
</head>
<body>
	<div class="container">
		<div class="checkmark">✓</div>
		<h1>Authorization Successful!</h1>
		<p>You can close this window and return to the terminal.</p>
	</div>
</body>
</html>
`)

		codeChan <- code
	})

	// Create server
	server := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", port),
		Handler: mux,
	}

	// Start server in background
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to listen on port %d: %w", port, err)
	}

	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Printf("Callback server error: %v\n", err)
		}
	}()

	return codeChan, server, nil
}

// exchangeCode exchanges authorization code for tokens
func (f *OAuthFlow) exchangeCode(ctx context.Context, code, codeVerifier string) (*Token, error) {
	// Exchange code for token with PKCE verifier
	oauth2Token, err := f.oauth2Config.Exchange(ctx, code,
		oauth2.SetAuthURLParam("code_verifier", codeVerifier),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code for token: %w", err)
	}

	// Convert oauth2.Token to our Token type
	token := &Token{
		AccessToken:  oauth2Token.AccessToken,
		RefreshToken: oauth2Token.RefreshToken,
		TokenType:    oauth2Token.TokenType,
		ExpiresAt:    oauth2Token.Expiry,
		CreatedAt:    time.Now(),
	}

	// Get scopes from token response
	// GitHub returns scopes in the X-OAuth-Scopes header or as part of token metadata
	if scopesRaw := oauth2Token.Extra("scope"); scopesRaw != nil {
		if scopeStr, ok := scopesRaw.(string); ok {
			token.Scopes = strings.Split(scopeStr, ",")
			// Trim whitespace
			for i := range token.Scopes {
				token.Scopes[i] = strings.TrimSpace(token.Scopes[i])
			}
		}
	}

	// If scopes are empty, use the requested scopes
	if len(token.Scopes) == 0 {
		token.Scopes = f.config.Scopes
	}

	return token, nil
}

// RefreshToken refreshes an OAuth token using the refresh token
func RefreshToken(ctx context.Context, config *OAuthConfig, refreshToken string) (*Token, error) {
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  config.AuthURL,
			TokenURL: config.TokenURL,
		},
	}

	// Create a token source with the refresh token
	token := &oauth2.Token{
		RefreshToken: refreshToken,
	}

	tokenSource := oauth2Config.TokenSource(ctx, token)
	newToken, err := tokenSource.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}

	// Convert to our Token type
	result := &Token{
		AccessToken:  newToken.AccessToken,
		RefreshToken: newToken.RefreshToken,
		TokenType:    newToken.TokenType,
		ExpiresAt:    newToken.Expiry,
		CreatedAt:    time.Now(),
	}

	// Get scopes
	if scopesRaw := newToken.Extra("scope"); scopesRaw != nil {
		if scopeStr, ok := scopesRaw.(string); ok {
			result.Scopes = strings.Split(scopeStr, ",")
			for i := range result.Scopes {
				result.Scopes[i] = strings.TrimSpace(result.Scopes[i])
			}
		}
	}

	return result, nil
}

// RevokeToken revokes an OAuth token
func RevokeToken(ctx context.Context, config *OAuthConfig, token string) error {
	// GitHub's token revocation endpoint
	revokeURL := strings.Replace(config.TokenURL, "/access_token", "/revoke", 1)

	data := url.Values{}
	data.Set("access_token", token)

	req, err := http.NewRequestWithContext(ctx, "DELETE", revokeURL, strings.NewReader(data.Encode()))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(config.ClientID, config.ClientSecret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to revoke token: %s", string(body))
	}

	return nil
}

// ValidateToken validates an OAuth token by making a request to GitHub API
func ValidateToken(ctx context.Context, token, apiURL string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL+"/user", nil)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		var errorResp struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &errorResp)
		return fmt.Errorf("token validation failed: %s", errorResp.Message)
	}

	return nil
}

// openBrowser opens the default browser to the given URL
func openBrowser(url string) error {
	var cmd string
	var args []string

	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
		args = []string{url}
	case "windows":
		cmd = "cmd"
		args = []string{"/c", "start", url}
	default: // linux, freebsd, openbsd, netbsd
		cmd = "xdg-open"
		args = []string{url}
	}

	return exec.Command(cmd, args...).Start()
}
