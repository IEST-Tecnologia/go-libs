// Package keycloak provides a client for the Keycloak Admin REST API and
// OpenID Connect endpoints. It handles service-account authentication via the
// client-credentials grant and caches the resulting access token until it is
// about to expire.
package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// KeycloakConfig holds the connection parameters for a Keycloak server.
type KeycloakConfig struct {
	URL          string // Base URL of the Keycloak server, e.g. "https://auth.example.com"
	Realm        string // Realm name
	ClientID     string // Client ID used for the service-account credentials grant
	ClientSecret string // Client secret for the service account
}

// Client is a thread-safe Keycloak API client. Create one with NewClient.
type Client struct {
	mu          sync.Mutex
	config      *KeycloakConfig
	httpClient  *http.Client
	accessToken string
	tokenExpiry time.Time
}

// TokenResponse is the raw response from the OpenID Connect token endpoint.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	TokenType        string `json:"token_type"`
}

// TokenIntrospectionResponse is the response from the token introspection endpoint.
type TokenIntrospectionResponse struct {
	Active            bool           `json:"active"`
	Scope             string         `json:"scope"`
	ClientID          string         `json:"client_id"`
	Username          string         `json:"username"`
	TokenType         string         `json:"token_type"`
	Exp               int64          `json:"exp"`
	Iat               int64          `json:"iat"`
	Sub               string         `json:"sub"`
	ResourceAccess    map[string]any `json:"resource_access"`
	RealmAccess       RealmAccess    `json:"realm_access"`
	PreferredUsername string         `json:"preferred_username"`
}

// RealmAccess contains the realm-level roles assigned to a token subject.
type RealmAccess struct {
	Roles []string `json:"roles"`
}

// User represents a Keycloak user returned by the Admin API.
type User struct {
	ID            string         `json:"id"`
	Username      string         `json:"username"`
	Email         string         `json:"email"`
	FirstName     string         `json:"firstName"`
	LastName      string         `json:"lastName"`
	Enabled       bool           `json:"enabled"`
	EmailVerified bool           `json:"emailVerified"`
	Attributes    map[string]any `json:"attributes,omitempty"`
}

// Group represents a Keycloak group returned by the Admin API.
type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"` // Fully-qualified path, e.g. "/ParentGroup/ChildGroup"
}

var (
	// ErrMissingToken is returned when the Authorization header is empty or contains no token.
	ErrMissingToken = errors.New("missing token")
	// ErrInvalidBearer is returned when the Authorization header is not a valid Bearer scheme.
	ErrInvalidBearer = errors.New("invalid bearer token")
)

// ExtractBearerToken parses a Bearer token from an Authorization header value.
// It returns ErrMissingToken if the header is empty or the token part is blank,
// and ErrInvalidBearer if the scheme is not "Bearer".
func ExtractBearerToken(authHeader string) (string, error) {
	if authHeader == "" {
		return "", ErrMissingToken
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return "", ErrInvalidBearer
	}

	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", ErrMissingToken
	}

	return token, nil
}

// NewClient creates a new Client from the given configuration.
func NewClient(cfg *KeycloakConfig) *Client {
	return &Client{
		config: cfg,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// getAccessToken returns a valid service-account access token, fetching a new
// one via the client-credentials grant when the cached token is missing or
// within 30 seconds of expiry.
func (c *Client) getAccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.accessToken != "" && time.Now().Before(c.tokenExpiry) {
		token := c.accessToken
		c.mu.Unlock()
		return token, nil
	}
	c.mu.Unlock()

	tokenURL := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token",
		c.config.URL, c.config.Realm)

	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", c.config.ClientID)
	data.Set("client_secret", c.config.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to create token request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to request token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("failed to get token: status %d, body: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", fmt.Errorf("failed to decode token response: %w", err)
	}

	c.mu.Lock()
	c.accessToken = tokenResp.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn-30) * time.Second)
	c.mu.Unlock()

	return tokenResp.AccessToken, nil
}

// doAuthedRequest performs an HTTP request authenticated with the service-account
// Bearer token. It obtains (or reuses) the token via getAccessToken before sending.
func (c *Client) doAuthedRequest(ctx context.Context, method, url string, body io.Reader) (*http.Response, error) {
	token, err := c.getAccessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return c.httpClient.Do(req)
}
