package tokenmanager

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/github/github-mcp-server/pkg/auth"
)

// Manager handles token refresh and lifecycle
type Manager struct {
	storage      *auth.TokenStorage
	oauthConfig  *auth.OAuthConfig
	host         string

	mu           sync.RWMutex
	currentToken *auth.Token
}

// NewManager creates a token manager
func NewManager(storage *auth.TokenStorage, oauthCfg *auth.OAuthConfig, host string, initialToken *auth.Token) *Manager {
	return &Manager{
		storage:      storage,
		oauthConfig:  oauthCfg,
		host:         host,
		currentToken: initialToken,
	}
}

// GetValidToken returns a valid token, refreshing if necessary
// This method is safe for concurrent use
func (m *Manager) GetValidToken(ctx context.Context) (string, error) {
	m.mu.RLock()
	token := m.currentToken
	m.mu.RUnlock()

	// Check if token is valid
	if token != nil && token.IsValid() {
		return token.AccessToken, nil
	}

	// Token needs refresh
	return m.refreshToken(ctx)
}

// refreshToken refreshes the OAuth token
// Uses locking to prevent duplicate refresh attempts
func (m *Manager) refreshToken(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Double-check if another goroutine already refreshed
	if m.currentToken != nil && m.currentToken.IsValid() {
		return m.currentToken.AccessToken, nil
	}

	// If no token at all, we can't proceed
	if m.currentToken == nil {
		return "", fmt.Errorf("no token available")
	}

	// OAuth App tokens don't have refresh tokens and don't expire
	// Just return the current access token
	if m.currentToken.RefreshToken == "" {
		return m.currentToken.AccessToken, nil
	}

	// GitHub App path: refresh using refresh token
	// Attempt refresh with exponential backoff
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 1s, 2s, 4s
			backoff := time.Duration(1<<uint(attempt-1)) * time.Second
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}

		newToken, err := auth.RefreshToken(ctx, m.oauthConfig, m.currentToken.RefreshToken)
		if err != nil {
			lastErr = err
			continue
		}

		// Update current token
		m.currentToken = newToken

		// Save to storage
		if err := m.storage.Save(m.host, newToken); err != nil {
			// Log warning but don't fail - we have the token in memory
			fmt.Printf("Warning: failed to save refreshed token: %v\n", err)
		}

		return newToken.AccessToken, nil
	}

	return "", fmt.Errorf("failed to refresh token after 3 attempts: %w", lastErr)
}

// UpdateToken updates the current token (useful after manual re-authentication)
func (m *Manager) UpdateToken(token *auth.Token) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentToken = token
}

// GetCurrentToken returns a copy of the current token
func (m *Manager) GetCurrentToken() *auth.Token {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.currentToken == nil {
		return nil
	}

	// Return a copy to prevent external modifications
	tokenCopy := *m.currentToken
	return &tokenCopy
}

// WrapHTTPClient wraps an http.Client to use managed tokens
func (m *Manager) WrapHTTPClient(client *http.Client) *http.Client {
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}

	return &http.Client{
		Transport: &RefreshableTransport{
			Base:    transport,
			Manager: m,
		},
		CheckRedirect: client.CheckRedirect,
		Jar:           client.Jar,
		Timeout:       client.Timeout,
	}
}
