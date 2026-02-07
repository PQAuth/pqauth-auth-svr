package refresh

import (
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-core/oauth/config"
	"github.com/PQAuth/pqauth-core/utils/storage/interfaces"
)

// IRefreshTokenService defines the interface for refresh token operations
type IRefreshTokenService interface {
	// GenerateRefreshToken creates a new refresh token
	GenerateRefreshToken(clientID, userID string, scope []string) (*models.RefreshToken, error)

	// ValidateRefreshToken validates a refresh token
	ValidateRefreshToken(tokenID string) (*models.RefreshToken, error)

	// RevokeRefreshToken revokes a refresh token
	RevokeRefreshToken(tokenID string) error

	// RotateRefreshToken creates a new refresh token and revokes the old one
	RotateRefreshToken(oldTokenID string) (*models.RefreshToken, error)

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
	// Generate token ID
	tokenID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, config.NewInvalidRequestError("failed to generate refresh token")
	}

	// Generate family ID (for token rotation tracking)
	familyID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, config.NewInvalidRequestError("failed to generate family ID")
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

	// Store refresh token (you'll need to add this method to IPersistentDB)
	// For now, this is a placeholder - you should implement StoreRefreshToken in your DB interface
	// if err := s.db.StoreRefreshToken(refreshToken); err != nil {
	// 	return nil, config.NewInvalidRequestError("failed to store refresh token")
	// }

	return refreshToken, nil
}

// ValidateRefreshToken validates a refresh token
func (s *RefreshTokenService) ValidateRefreshToken(tokenID string) (*models.RefreshToken, error) {
	if tokenID == "" {
		return nil, config.NewInvalidTokenError("token_id is required")
	}

	// Retrieve refresh token (you'll need to add this method to IPersistentDB)
	// refreshToken, err := s.db.GetRefreshToken(tokenID)
	// if err != nil {
	// 	return nil, config.NewInvalidTokenError("refresh token not found")
	// }

	// For now, return a placeholder error
	return nil, config.NewInvalidTokenError("refresh token validation not fully implemented - add GetRefreshToken to DB interface")

	// Check if token is revoked
	// if refreshToken.Revoked {
	// 	// If token reuse is detected and RevokeTokenFamily is enabled
	// 	if s.config.RevokeTokenFamily {
	// 		// Revoke entire token family
	// 		s.RevokeTokenFamily(refreshToken.FamilyId)
	// 	}
	// 	return nil, config.NewInvalidTokenError("refresh token has been revoked")
	// }

	// Check if token is expired
	// if time.Now().After(refreshToken.ExpiresAt) {
	// 	return nil, config.NewExpiredTokenError("refresh token has expired")
	// }

	// return refreshToken, nil
}

// RevokeRefreshToken revokes a refresh token
func (s *RefreshTokenService) RevokeRefreshToken(tokenID string) error {
	if tokenID == "" {
		return config.NewInvalidTokenError("token_id is required")
	}

	// Retrieve and revoke token (you'll need to add these methods to IPersistentDB)
	// refreshToken, err := s.db.GetRefreshToken(tokenID)
	// if err != nil {
	// 	return config.NewInvalidTokenError("refresh token not found")
	// }

	// refreshToken.Revoked = true
	// if err := s.db.UpdateRefreshToken(refreshToken); err != nil {
	// 	return config.NewInvalidRequestError("failed to revoke refresh token")
	// }

	return config.NewInvalidRequestError("refresh token revocation not fully implemented - add GetRefreshToken and UpdateRefreshToken to DB interface")
}

// RotateRefreshToken creates a new refresh token and revokes the old one
func (s *RefreshTokenService) RotateRefreshToken(oldTokenID string) (*models.RefreshToken, error) {
	// Validate old token
	oldToken, err := s.ValidateRefreshToken(oldTokenID)
	if err != nil {
		return nil, err
	}

	// Generate new token ID
	newTokenID, err := s.crypto.GenerateRandomString(s.config.TokenIDLength)
	if err != nil {
		return nil, config.NewInvalidRequestError("failed to generate new refresh token")
	}

	now := time.Now()
	newToken := &models.RefreshToken{
		TokenId:   newTokenID,
		FamilyId:  oldToken.FamilyId, // Keep same family ID
		TokenType: "refresh_token",
		Scope:     oldToken.Scope,
		ClientID:  oldToken.ClientID,
		UserID:    oldToken.UserID,
		IssuedAt:  now,
		ExpiresAt: now.Add(s.config.TokenDuration),
		Revoked:   false,
	}

	// Store new token
	// if err := s.db.StoreRefreshToken(newToken); err != nil {
	// 	return nil, config.NewInvalidRequestError("failed to store new refresh token")
	// }

	// Revoke old token if configured
	if s.config.RevokeOldToken {
		s.RevokeRefreshToken(oldTokenID)
	}

	return newToken, nil
}

// RevokeTokenFamily revokes all tokens in a token family
func (s *RefreshTokenService) RevokeTokenFamily(familyID string) error {
	if familyID == "" {
		return config.NewInvalidRequestError("family_id is required")
	}

	// This would require a new DB method to get all tokens by family ID
	// tokens, err := s.db.GetRefreshTokensByFamily(familyID)
	// if err != nil {
	// 	return config.NewInvalidRequestError("failed to get tokens by family")
	// }

	// for _, token := range tokens {
	// 	token.Revoked = true
	// 	s.db.UpdateRefreshToken(&token)
	// }

	return config.NewInvalidRequestError("token family revocation not fully implemented - add GetRefreshTokensByFamily to DB interface")
}
