package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// GetUserByUsername fetches the user with the given username using an exact-match
// query. Returns an error if no user is found.
func (c *Client) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	usersURL := fmt.Sprintf("%s/admin/realms/%s/users?username=%s&exact=true",
		c.config.URL, c.config.Realm, url.QueryEscape(username))

	resp, err := c.doAuthedRequest(ctx, "GET", usersURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get user by username: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to get user by username: status %d, body: %s", resp.StatusCode, string(body))
	}

	var users []User
	if err := json.NewDecoder(resp.Body).Decode(&users); err != nil {
		return nil, fmt.Errorf("failed to decode user response: %w", err)
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	return &users[0], nil
}
