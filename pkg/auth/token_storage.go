package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Token represents an OAuth token with metadata
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scopes       []string  `json:"scopes"`
	CreatedAt    time.Time `json:"created_at"`
}

// IsValid checks if a token is still valid (not expired)
// Uses a 5-minute buffer to refresh tokens before they expire
func (t *Token) IsValid() bool {
	if t.AccessToken == "" {
		return false
	}

	// OAuth App tokens don't have refresh tokens and never expire
	// Only check expiration if we have a refresh token (GitHub App scenario)
	if t.RefreshToken == "" {
		return true
	}

	// For GitHub Apps with refresh tokens, check if token expires in more than 5 minutes
	return time.Until(t.ExpiresAt) > 5*time.Minute
}

// tokenFile represents the JSON structure stored on disk
type tokenFile struct {
	Version     string              `json:"version"`
	DefaultHost string              `json:"default_host"`
	Tokens      map[string]*Token   `json:"tokens"`
}

// TokenStorage manages persistent token storage
type TokenStorage struct {
	filePath string
	mu       sync.RWMutex
}

// NewTokenStorage creates a token storage instance
// Creates the directory if it doesn't exist
func NewTokenStorage(path string) (*TokenStorage, error) {
	// Ensure directory exists with secure permissions
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create token directory: %w", err)
	}

	return &TokenStorage{
		filePath: path,
	}, nil
}

// Load reads token from disk for a specific host
func (s *TokenStorage) Load(host string) (*Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Check if file exists
	if _, err := os.Stat(s.filePath); os.IsNotExist(err) {
		return nil, errors.New("token file does not exist")
	}

	// Check file permissions - must be 0600 or more restrictive
	info, err := os.Stat(s.filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat token file: %w", err)
	}
	mode := info.Mode().Perm()
	if mode&0077 != 0 {
		return nil, fmt.Errorf("token file has insecure permissions %o (should be 0600)", mode)
	}

	// Read file
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read token file: %w", err)
	}

	// Parse JSON
	var tf tokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return nil, fmt.Errorf("failed to parse token file: %w", err)
	}

	// Get token for host
	token, ok := tf.Tokens[host]
	if !ok {
		return nil, fmt.Errorf("no token found for host %s", host)
	}

	return token, nil
}

// Save writes token to disk for a specific host
// Uses atomic write (write to temp, then rename)
func (s *TokenStorage) Save(host string, token *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Load existing file or create new
	var tf tokenFile
	if data, err := os.ReadFile(s.filePath); err == nil {
		if err := json.Unmarshal(data, &tf); err != nil {
			// If file is corrupted, back it up and start fresh
			backupPath := s.filePath + ".bak"
			_ = os.Rename(s.filePath, backupPath)
			tf = tokenFile{
				Version:     "1",
				DefaultHost: host,
				Tokens:      make(map[string]*Token),
			}
		}
	} else {
		tf = tokenFile{
			Version:     "1",
			DefaultHost: host,
			Tokens:      make(map[string]*Token),
		}
	}

	// Update token
	tf.Tokens[host] = token

	// Marshal to JSON
	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal token: %w", err)
	}

	// Atomic write: write to temp file, then rename
	tempPath := s.filePath + ".tmp"
	if err := os.WriteFile(tempPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write temp token file: %w", err)
	}

	if err := os.Rename(tempPath, s.filePath); err != nil {
		_ = os.Remove(tempPath) // Clean up temp file
		return fmt.Errorf("failed to rename token file: %w", err)
	}

	return nil
}

// Delete removes token for a specific host
func (s *TokenStorage) Delete(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Read existing file
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Already deleted
		}
		return fmt.Errorf("failed to read token file: %w", err)
	}

	// Parse JSON
	var tf tokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return fmt.Errorf("failed to parse token file: %w", err)
	}

	// Delete token
	delete(tf.Tokens, host)

	// If no tokens left, delete the file
	if len(tf.Tokens) == 0 {
		return os.Remove(s.filePath)
	}

	// Save updated file
	data, err = json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal token: %w", err)
	}

	return os.WriteFile(s.filePath, data, 0600)
}
