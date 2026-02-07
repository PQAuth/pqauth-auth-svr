package client

import (
	"strings"

	"github.com/PQAuth/pqauth-auth-svr/oauth/config"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// IClientService defines the interface for client management operations
type IClientService interface {
	// ValidateClient validates a client's credentials
	ValidateClient(clientID, clientSecret string) (*models.Client, error)

	// GetClient retrieves a client by ID
	GetClient(clientID string) (*models.Client, error)

	// ValidateRedirectURI validates if the redirect URI is allowed for the client
	ValidateRedirectURI(client *models.Client, redirectURI string) bool

	// IsPublicClient checks if the client is a public client
	IsPublicClient(client *models.Client) bool
}

// ClientService implements client management operations
type ClientService struct {
	db     interfaces.IPersistentDB
	config *config.OAuthConfig
}

// NewClientService creates a new client service
func NewClientService(database interfaces.IPersistentDB, cfg *config.OAuthConfig) *ClientService {
	return &ClientService{
		db:     database,
		config: cfg,
	}
}

// ValidateClient validates a client's credentials
func (s *ClientService) ValidateClient(clientID, clientSecret string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	client, err := s.db.GetClient(clientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	// Public clients don't require client_secret
	if s.IsPublicClient(client) {
		if s.config.AllowPublicClients {
			return client, nil
		}
		return nil, utils.NewInvalidClientError("public clients are not allowed")
	}

	// Confidential clients require client_secret
	if client.Secret != clientSecret {
		return nil, utils.NewInvalidClientError("invalid client credentials")
	}

	return client, nil
}

// GetClient retrieves a client by ID
func (s *ClientService) GetClient(clientID string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	client, err := s.db.GetClient(clientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	return client, nil
}

// ValidateRedirectURI validates if the redirect URI is allowed for the client
func (s *ClientService) ValidateRedirectURI(client *models.Client, redirectURI string) bool {
	if redirectURI == "" {
		return false
	}

	// Exact match check
	for _, allowedURI := range client.RedirectURIs {
		if allowedURI == redirectURI {
			return true
		}

		// Support wildcard matching for localhost development
		// e.g., "http://localhost:*" matches "http://localhost:3000"
		if strings.Contains(allowedURI, "*") {
			if matchesWildcard(allowedURI, redirectURI) {
				return true
			}
		}
	}

	return false
}

// IsPublicClient checks if the client is a public client
func (s *ClientService) IsPublicClient(client *models.Client) bool {
	return client.Type == "public" || client.Secret == ""
}

// matchesWildcard checks if a URI matches a wildcard pattern
func matchesWildcard(pattern, uri string) bool {
	// Simple wildcard matching for localhost
	// Convert pattern like "http://localhost:*" to prefix "http://localhost:"
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(uri, prefix)
	}
	return false
}
