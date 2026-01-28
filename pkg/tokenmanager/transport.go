package tokenmanager

import (
	"context"
	"fmt"
	"net/http"
)

// RefreshableTransport injects tokens and handles refresh on 401
type RefreshableTransport struct {
	Base    http.RoundTripper
	Manager *Manager
}

// RoundTrip implements http.RoundTripper
// It adds the Authorization header and handles token refresh on 401 errors
func (t *RefreshableTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Get valid token (may trigger refresh)
	token, err := t.Manager.GetValidToken(req.Context())
	if err != nil {
		return nil, fmt.Errorf("failed to get valid token: %w", err)
	}

	// Clone request to avoid modifying the original
	reqClone := req.Clone(req.Context())
	reqClone.Header.Set("Authorization", "Bearer "+token)

	// Execute request
	resp, err := t.Base.RoundTrip(reqClone)
	if err != nil {
		return resp, err
	}

	// Check for 401 Unauthorized - token may be invalid
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close() // Close the response body before retry

		// Try to refresh token and retry once
		newToken, refreshErr := t.Manager.refreshToken(req.Context())
		if refreshErr != nil {
			// Return original 401 response if refresh fails
			return resp, nil
		}

		// Retry with new token
		retryReq := req.Clone(req.Context())
		retryReq.Header.Set("Authorization", "Bearer "+newToken)
		return t.Base.RoundTrip(retryReq)
	}

	return resp, nil
}

// refreshToken is a helper that calls the manager's refresh method
func (t *RefreshableTransport) refreshToken(ctx context.Context) (string, error) {
	return t.Manager.refreshToken(ctx)
}
