// Package client_credentials implements the OAuth 2.0 Client Credentials Grant (RFC 6749 - 4.4).
// This grant type is used for machine-to-machine (M2M) authentication where no user is involved.
package client_credentials

import (
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
)

// IClientCredentialsService defines the interface for the client credentials grant
type IClientCredentialsService interface {
	// GenerateToken issues an access token for a client acting on its own behalf.
	// keyID is the signing key identifier embedded in the JWT header (kid claim).
	// userID is intentionally empty for client credentials tokens (no resource owner).
	GenerateToken(clientID string, scope []string, signingKey *jwt.SigningKey, keyID string) (*models.AccessToken, error)
}

// ClientCredentialsService implements the client credentials grant
type ClientCredentialsService struct {
	accessTokenService access.IAccessTokenService
}

// NewClientCredentialsService creates a new ClientCredentialsService
func NewClientCredentialsService(accessTokenService access.IAccessTokenService) *ClientCredentialsService {
	return &ClientCredentialsService{
		accessTokenService: accessTokenService,
	}
}

// GenerateToken issues an access token for a confidential client acting as itself.
// The userID is empty because there is no resource owner in the client credentials flow.
func (s *ClientCredentialsService) GenerateToken(clientID string, scope []string, signingKey *jwt.SigningKey, keyID string) (*models.AccessToken, error) {
	// userID is empty — client credentials tokens have no resource owner subject
	return s.accessTokenService.GenerateAccessToken(clientID, "", scope, signingKey, keyID, nil)
}
