package refresh

import (
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// IRefreshTokenService defines the interface for refresh token operations
type IRefreshTokenService interface {
	// GenerateRefreshToken creates a new refresh token
	GenerateRefreshToken(clientID, userID string, scope []string) (*models.RefreshToken, error)

	// ValidateRefreshToken validates a refresh token
	ValidateRefreshToken(tokenID string) (*models.RefreshToken, error)

	// RevokeRefreshToken revokes a refresh token
	RevokeRefreshToken(tokenID string) error

	// RotateRefreshToken creates a new refresh token and revokes the old one.
	// clientID must be the ID of the client making the request; the token is
	// rejected before any mutation if it was not issued to that client (RFC 6749 - 6).
	RotateRefreshToken(oldTokenID, clientID string) (*models.RefreshToken, error)

	// RevokeTokenFamily revokes all tokens in a token family (for security breach)
	RevokeTokenFamily(familyID string) error
}

// RefreshTokenService implements refresh token operations with token rotation
type RefreshTokenService struct {
	db     interfaces.IPersistentDB
	cache  interfaces.ICacheDB
	crypto cryptography.CryptoHelper
	config *RefreshTokenConfig
}

// RefreshTokenConfig holds refresh token configuration
type RefreshTokenConfig struct {
	TokenDuration     time.Duration
	RotateOnUse       bool // Enable token rotation
	RevokeOldToken    bool // Revoke old token on rotation
	RevokeTokenFamily bool // Revoke entire family on reuse detection
	TokenIDLength     int  // Length of token ID
}

// NewRefreshTokenService creates a new refresh token service
func NewRefreshTokenService(
	database interfaces.IPersistentDB,
	cache interfaces.ICacheDB,
	crypto cryptography.CryptoHelper,
	config *RefreshTokenConfig,
) *RefreshTokenService {
	if config == nil {
		config = &RefreshTokenConfig{
			TokenDuration:     30 * 24 * time.Hour, // 30 days
			RotateOnUse:       true,
			RevokeOldToken:    true,
			RevokeTokenFamily: true,
			TokenIDLength:     32,
		}
	}

	return &RefreshTokenService{
		db:     database,
		cache:  cache,
		crypto: crypto,
		config: config,
	}
}

// GenerateRefreshToken creates a new refresh token
func (s *RefreshTokenService) GenerateRefreshToken(clientID, userID string, scope []string) (*models.RefreshToken, error) {
	tokenID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, utils.NewInvalidRequestError("failed to generate refresh token")
	}

	familyID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, utils.NewInvalidRequestError("failed to generate family ID")
	}

	now := time.Now()
	refreshToken := &models.RefreshToken{
		TokenId:   tokenID,
		FamilyId:  familyID,
		TokenType: "refresh_token",
		Scope:     scope,
		ClientID:  clientID,
		UserID:    userID,
		IssuedAt:  now,
		ExpiresAt: now.Add(s.config.TokenDuration),
		Revoked:   false,
	}

	// Store refresh token in database
	if err := s.db.StoreRefreshToken(refreshToken); err != nil {
		return nil, utils.NewInvalidRequestError("failed to store refresh token")
	}

	return refreshToken, nil
}

// ValidateRefreshToken validates a refresh token
func (s *RefreshTokenService) ValidateRefreshToken(tokenID string) (*models.RefreshToken, error) {
	if tokenID == "" {
		return nil, utils.NewInvalidTokenError("token_id is required")
	}

	// Retrieve refresh token
	refreshToken, err := s.db.GetRefreshToken(tokenID)
	if err != nil {
		return nil, utils.NewInvalidTokenError("refresh token not found")
	}

	// Check if token is revoked
	if refreshToken.Revoked {
		// Token reuse detected — revoke the entire family so all sibling tokens
		// are invalidated before returning an error to the caller.
		if s.config.RevokeTokenFamily {
			if err := s.RevokeTokenFamily(refreshToken.FamilyId); err != nil {
				return nil, err
			}
		}
		return nil, utils.NewInvalidTokenError("refresh token has been revoked")
	}

	// Check if token is expired
	if time.Now().After(refreshToken.ExpiresAt) {
		return nil, utils.NewInvalidTokenError("refresh token has expired")
	}

	return refreshToken, nil
}

// RevokeRefreshToken revokes a refresh token
func (s *RefreshTokenService) RevokeRefreshToken(tokenID string) error {
	if tokenID == "" {
		return utils.NewInvalidTokenError("token_id is required")
	}

	// Retrieve token
	refreshToken, err := s.db.GetRefreshToken(tokenID)
	if err != nil {
		return utils.NewInvalidTokenError("refresh token not found")
	}

	// Mark as revoked
	refreshToken.Revoked = true
	if err := s.db.UpdateRefreshToken(refreshToken); err != nil {
		return utils.NewInvalidRequestError("failed to revoke refresh token")
	}

	return nil
}

// RotateRefreshToken creates a new refresh token and revokes the old one.
// The clientID parameter is validated against the token's stored client BEFORE
// any mutation occurs, preventing a DoS where a stolen token is rotated by a
// different client, revoking the legitimate owner's token (RFC 6749 - 6).
func (s *RefreshTokenService) RotateRefreshToken(oldTokenID, clientID string) (*models.RefreshToken, error) {
	oldToken, err := s.ValidateRefreshToken(oldTokenID)
	if err != nil {
		return nil, err
	}

	// Require a non-empty clientID — callers must always identify which client is
	// presenting the token. Allowing an empty clientID would silently skip the
	// binding check below, letting any caller rotate a token it does not own.
	if clientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required for token rotation")
	}

	// Validate client binding before touching any state (RFC 6749 - 6).
	// This check must happen before any mutation so a stolen token cannot be
	// rotated by a different client, causing the legitimate owner's session to
	// be revoked (DoS via refresh token reuse).
	if oldToken.ClientID != clientID {
		return nil, utils.NewInvalidGrantError("refresh token was not issued to this client")
	}

	newTokenID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, utils.NewInvalidRequestError("failed to generate new refresh token")
	}

	now := time.Now()
	newToken := &models.RefreshToken{
		TokenId:   newTokenID,
		FamilyId:  oldToken.FamilyId, // Keep same family ID for reuse detection
		TokenType: "refresh_token",
		Scope:     oldToken.Scope,
		ClientID:  oldToken.ClientID,
		UserID:    oldToken.UserID,
		IssuedAt:  now,
		ExpiresAt: now.Add(s.config.TokenDuration),
		Revoked:   false,
	}

	// Store new token
	if err := s.db.StoreRefreshToken(newToken); err != nil {
		return nil, utils.NewInvalidRequestError("failed to store new refresh token")
	}

	if s.config.RevokeOldToken {
		if err := s.RevokeRefreshToken(oldTokenID); err != nil {
			// Attempt to roll back the new token so the client can safely retry
			// with the old token. If rollback also fails (e.g. sustained DB outage),
			// both tokens are active — signal this with server_error so the caller
			// knows the issue is internal, not a client mistake.
			if rbErr := s.RevokeRefreshToken(newTokenID); rbErr != nil {
				return nil, utils.NewServerError("token rotation failed and rollback failed")
			}
			return nil, utils.NewInvalidRequestError("failed to revoke old refresh token")
		}
	}

	return newToken, nil
}

// RevokeTokenFamily revokes all tokens in a token family
func (s *RefreshTokenService) RevokeTokenFamily(familyID string) error {
	if familyID == "" {
		return utils.NewInvalidRequestError("family_id is required")
	}

	// Get all tokens in the family
	tokens, err := s.db.GetRefreshTokensByFamily(familyID)
	if err != nil {
		return utils.NewInvalidRequestError("failed to get tokens by family")
	}

	// Revoke each token in the family; collect errors so partial failures are
	// visible to the caller rather than silently left in an inconsistent state.
	var firstErr error
	for _, token := range tokens {
		token.Revoked = true
		if err := s.db.UpdateRefreshToken(token); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if firstErr != nil {
		return utils.NewInvalidRequestError("failed to revoke one or more tokens in the family")
	}

	return nil
}
