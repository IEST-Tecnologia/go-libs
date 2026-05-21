package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// GetUserGroups returns all groups the given user belongs to.
func (c *Client) GetUserGroups(ctx context.Context, userID string) ([]Group, error) {
	groupsURL := fmt.Sprintf("%s/admin/realms/%s/users/%s/groups",
		c.config.URL, c.config.Realm, userID)

	resp, err := c.doAuthedRequest(ctx, "GET", groupsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get groups: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to get groups: status %d, body: %s", resp.StatusCode, string(body))
	}

	var groups []Group
	if err := json.NewDecoder(resp.Body).Decode(&groups); err != nil {
		return nil, fmt.Errorf("failed to decode groups response: %w", err)
	}

	return groups, nil
}

// GetUserFirstGroupName returns the root segment of the path of the user's first
// group. For a nested path such as "/TI/Desenvolvimento" it returns "TI".
// If the user belongs to no groups it returns "Sem Departamento".
func (c *Client) GetUserFirstGroupName(ctx context.Context, userID string) (string, error) {
	groups, err := c.GetUserGroups(ctx, userID)
	if err != nil {
		return "", err
	}

	if len(groups) == 0 {
		return "Sem Departamento", nil
	}

	rootGroup := extractRootGroupFromPath(groups[0].Path)
	if rootGroup == "" {
		return groups[0].Name, nil
	}

	return rootGroup, nil
}

// extractRootGroupFromPath returns the first path segment of a Keycloak group
// path (e.g. "/TI/Desenvolvimento" → "TI", "/TI" → "TI").
func extractRootGroupFromPath(path string) string {
	trimmedPath := strings.TrimPrefix(path, "/")
	if trimmedPath == "" {
		return ""
	}
	return strings.SplitN(trimmedPath, "/", 2)[0]
}

// GetGroupMembers returns all direct members of the given group.
func (c *Client) GetGroupMembers(ctx context.Context, groupID string) ([]User, error) {
	membersURL := fmt.Sprintf("%s/admin/realms/%s/groups/%s/members",
		c.config.URL, c.config.Realm, groupID)

	resp, err := c.doAuthedRequest(ctx, "GET", membersURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get group members: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to get group members: status %d, body: %s", resp.StatusCode, string(body))
	}

	var members []User
	if err := json.NewDecoder(resp.Body).Decode(&members); err != nil {
		return nil, fmt.Errorf("failed to decode group members response: %w", err)
	}

	return members, nil
}

// GetGroupSubgroups returns the immediate child groups of the given group.
func (c *Client) GetGroupSubgroups(ctx context.Context, groupID string) ([]Group, error) {
	subgroupsURL := fmt.Sprintf("%s/admin/realms/%s/groups/%s/children",
		c.config.URL, c.config.Realm, groupID)

	resp, err := c.doAuthedRequest(ctx, "GET", subgroupsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get subgroups: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to get subgroups: status %d, body: %s", resp.StatusCode, string(body))
	}

	var subgroups []Group
	if err := json.NewDecoder(resp.Body).Decode(&subgroups); err != nil {
		return nil, fmt.Errorf("failed to decode subgroups response: %w", err)
	}

	return subgroups, nil
}

// GetAllGroupMembersRecursive returns the IDs of all members of the given group
// and every nested subgroup, with duplicates removed. Errors fetching a
// particular subgroup are printed as warnings and do not abort the traversal.
func (c *Client) GetAllGroupMembersRecursive(ctx context.Context, groupID string) ([]string, error) {
	memberIDsMap := make(map[string]bool)

	var fetchMembersRecursive func(string) error
	fetchMembersRecursive = func(gID string) error {
		members, err := c.GetGroupMembers(ctx, gID)
		if err != nil {
			fmt.Printf("Warning: failed to get members of group %s: %v\n", gID, err)
		} else {
			for _, member := range members {
				memberIDsMap[member.ID] = true
			}
		}

		subgroups, err := c.GetGroupSubgroups(ctx, gID)
		if err != nil {
			fmt.Printf("Warning: failed to get subgroups of group %s: %v\n", gID, err)
			return nil
		}

		for _, subgroup := range subgroups {
			if err := fetchMembersRecursive(subgroup.ID); err != nil {
				return err
			}
		}

		return nil
	}

	if err := fetchMembersRecursive(groupID); err != nil {
		return nil, err
	}

	memberIDs := make([]string, 0, len(memberIDsMap))
	for id := range memberIDsMap {
		memberIDs = append(memberIDs, id)
	}

	return memberIDs, nil
}

// GetUserGroupMemberIDs returns the IDs of all users that share the same root
// group as the given user, including members of any nested subgroups.
// Returns an empty slice if the user belongs to no groups.
func (c *Client) GetUserGroupMemberIDs(ctx context.Context, userID string) ([]string, error) {
	groups, err := c.GetUserGroups(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user groups: %w", err)
	}

	if len(groups) == 0 {
		return []string{}, nil
	}

	memberIDs, err := c.GetAllGroupMembersRecursive(ctx, groups[0].ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get group members recursively: %w", err)
	}

	return memberIDs, nil
}
