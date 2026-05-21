package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// IntrospectToken faz a introspecção de um token de acesso do usuário
func (c *Client) IntrospectToken(ctx context.Context, userAccessToken string) (*TokenIntrospectionResponse, error) {
	introspectURL := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token/introspect",
		c.config.URL, c.config.Realm)

	data := url.Values{}
	data.Set("token", userAccessToken)
	data.Set("client_id", c.config.ClientID)
	data.Set("client_secret", c.config.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, "POST", introspectURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create introspect request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to introspect token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to introspect token: status %d, body: %s", resp.StatusCode, string(body))
	}

	var introspectionResp TokenIntrospectionResponse
	if err := json.NewDecoder(resp.Body).Decode(&introspectionResp); err != nil {
		return nil, fmt.Errorf("failed to decode introspection response: %w", err)
	}

	return &introspectionResp, nil
}

// UserHasRole verifica se o usuário (através do seu token) possui uma role/permissão específica
// usando o endpoint de autorização UMA do Keycloak
func (c *Client) UserHasRole(ctx context.Context, userAccessToken, permission string) (bool, error) {
	tokenURL := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token",
		c.config.URL, c.config.Realm)

	data := url.Values{}
	data.Set("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket")
	data.Set("permission", permission)
	data.Set("audience", c.config.ClientID)
	data.Set("response_mode", "decision")

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return false, fmt.Errorf("failed to create permission request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+userAccessToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to check permission: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusOK {
		var result map[string]any
		if err := json.Unmarshal(body, &result); err == nil {
			if allowed, ok := result["result"].(bool); ok && allowed {
				return true, nil
			}
		}
		return false, nil
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return false, nil
	}

	return false, fmt.Errorf("unexpected status checking permission: %d, body: %s", resp.StatusCode, string(body))
}
