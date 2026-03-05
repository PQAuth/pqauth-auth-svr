package authorization

import (
	"strings"

	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// IScopeService defines the interface for scope validation and management.
// Scope validation is a core OAuth 2.0 concern (RFC 6749 - 3.3): the authorization
// server MUST validate that the requested scopes are within those registered for
// the client. Application code may extend this with user-consent logic.
type IScopeService interface {
	// ValidateRequestedScopes checks that all requested scopes are permitted for
	// the given client. Returns the filtered/allowed list of scopes.
	// If the client has no registered scopes, all provided scopes are allowed.
	ValidateRequestedScopes(client *models.Client, requestedScopes []string) ([]string, error)

	// GetDefaultScopes returns the scopes that should be applied when a client
	// makes a request without specifying any scope. The returned list is the
	// intersection of the server default scopes and the client's registered scopes.
	GetDefaultScopes(client *models.Client, serverDefaults []string) []string

	// FilterScopes returns only those scopes from the requested list that are
	// present in the allowed list. Used to downscope token claims.
	FilterScopes(requested []string, allowed []string) []string
}

// ScopeService implements IScopeService
type ScopeService struct{}

// NewScopeService creates a new ScopeService
func NewScopeService() *ScopeService {
	return &ScopeService{}
}

// ValidateRequestedScopes validates requested scopes against the client's registered scopes.
// If the client has no registered scopes configured, all requested scopes are allowed
// (backwards-compatible behaviour for clients that pre-date scope registration).
func (s *ScopeService) ValidateRequestedScopes(client *models.Client, requestedScopes []string) ([]string, error) {
	if client == nil {
		return nil, utils.NewInvalidClientError("client is required")
	}

	// No scopes requested — nothing to validate
	if len(requestedScopes) == 0 {
		return []string{}, nil
	}

	// Client has no registered scopes — allow all requested scopes (open policy)
	if len(client.Scopes) == 0 {
		return requestedScopes, nil
	}

	// Build a set of allowed scopes for O(1) lookup
	allowed := make(map[string]struct{}, len(client.Scopes))
	for _, sc := range client.Scopes {
		allowed[strings.TrimSpace(sc)] = struct{}{}
	}

	var accepted []string
	var rejected []string
	for _, sc := range requestedScopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if _, ok := allowed[sc]; ok {
			accepted = append(accepted, sc)
		} else {
			rejected = append(rejected, sc)
		}
	}

	if len(rejected) > 0 {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidScope,
			Description: "requested scope(s) not registered for this client: " + strings.Join(rejected, " "),
		}
	}

	return accepted, nil
}

// GetDefaultScopes returns default scopes for a client, filtered to those the
// client is registered for. serverDefaults are the scopes the AS applies when
// none are explicitly requested.
func (s *ScopeService) GetDefaultScopes(client *models.Client, serverDefaults []string) []string {
	if len(client.Scopes) == 0 {
		// Client unrestricted — return server defaults as-is
		return serverDefaults
	}
	return s.FilterScopes(serverDefaults, client.Scopes)
}

// FilterScopes returns the intersection of requested and allowed scope lists.
func (s *ScopeService) FilterScopes(requested []string, allowed []string) []string {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, sc := range allowed {
		allowedSet[strings.TrimSpace(sc)] = struct{}{}
	}

	var result []string
	for _, sc := range requested {
		sc = strings.TrimSpace(sc)
		if _, ok := allowedSet[sc]; ok {
			result = append(result, sc)
		}
	}
	return result
}
