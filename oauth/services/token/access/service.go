package access

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// generateJTI returns a cryptographically random 128-bit JWT ID (RFC 7519 §4.1.7).
// A unique jti ensures each access token is distinct in the database even when a
// deterministic signing algorithm (HMAC, EdDSA) is in use and two requests arrive
// with identical payloads within the same second.
func generateJTI() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is extremely rare; fall back to nanosecond timestamp.
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}


// IAccessTokenService defines the interface for access token operations
type IAccessTokenService interface {
	// GenerateAccessToken creates a new access token.
	// keyID is the key identifier that will be embedded in the JWT header (kid claim).
	// extraClaims are merged into the JWT payload (may be nil).
	GenerateAccessToken(clientID, userID string, scope []string, signingKey *jwt.SigningKey, keyID string, extraClaims map[string]any) (*models.AccessToken, error)

	// ValidateAccessToken validates an access token
	ValidateAccessToken(token string) (*models.AccessToken, error)

	// RevokeAccessToken revokes an access token
	RevokeAccessToken(token string) error

	// IntrospectToken validates and returns token information (RFC 7662)
	IntrospectToken(token string) (map[string]any, error)
}

// AccessTokenService implements access token operations
type AccessTokenService struct {
	db     interfaces.IPersistentDB
	cache  interfaces.ICacheDB
	jwt    jwt.JWTHelper
	config *AccessTokenConfig
}

// AccessTokenConfig holds access token configuration
type AccessTokenConfig struct {
	TokenDuration time.Duration
	Issuer        string
	Audience      []string // Optional audience claim
}

// NewAccessTokenService creates a new access token service
func NewAccessTokenService(
	database interfaces.IPersistentDB,
	cache interfaces.ICacheDB,
	jwtHelper jwt.JWTHelper,
	config *AccessTokenConfig,
) *AccessTokenService {
	if config == nil {
		config = &AccessTokenConfig{
			TokenDuration: time.Hour,
			Issuer:        "pqauth",
		}
	}

	return &AccessTokenService{
		db:     database,
		cache:  cache,
		jwt:    jwtHelper,
		config: config,
	}
}

// GenerateAccessToken creates a new access token.
// keyID is embedded in the JWT header as the "kid" (key ID) parameter so that
// resource servers using JWKS verification can look up the correct public key.
// extraClaims are merged into the JWT payload before signing (may be nil).
// Standard claims (sub, client_id, scope, iss, exp) take precedence over extraClaims.
func (s *AccessTokenService) GenerateAccessToken(
	clientID, userID string,
	scope []string,
	signingKey *jwt.SigningKey,
	keyID string,
	extraClaims map[string]any,
) (*models.AccessToken, error) {
	now := time.Now()
	expiresAt := now.Add(s.config.TokenDuration)

	// Start with extra claims so standard claims can override them.
	payload := make(map[string]any, len(extraClaims)+3)
	for k, v := range extraClaims {
		payload[k] = v
	}
	payload["sub"] = userID
	payload["client_id"] = clientID
	payload["scope"] = strings.Join(scope, " ")

	// JWT options — include kid so resource servers can look up the right JWKS key,
	// and jti so every token is cryptographically unique (prevents duplicate-key errors
	// with deterministic algorithms like HMAC/EdDSA and enables replay protection).
	options := &jwt.JWTOptions{
		Issuer:    s.config.Issuer,
		ExpiresIn: s.config.TokenDuration,
		KeyID:     keyID,
		JWTID:     generateJTI(),
	}

	// Add audience if configured
	if len(s.config.Audience) > 0 {
		options.Audience = s.config.Audience
	}
	// Sign JWT token
	tokenString, err := s.jwt.Sign(payload, signingKey, options)
	if err != nil {
		return nil, &AccessTokenError{
			Code:        "server_error",
			Description: fmt.Sprintf("failed to generate access token: %v", err),
		}
	}

	// Create access token model
	accessToken := &models.AccessToken{
		Token:     tokenString,
		TokenType: "Bearer",
		ExpiresIn: int64(s.config.TokenDuration.Seconds()),
		Scope:     scope,
		ClientID:  clientID,
		UserID:    userID,
		ExpiresAt: expiresAt,
		Revoked:   false,
		CreatedAt: now,
	}

	// Store access token in database
	if err := s.db.StoreAccessToken(accessToken); err != nil {
		return nil, &AccessTokenError{
			Code:        "server_error",
			Description: "failed to store access token",
		}
	}

	return accessToken, nil
}

// ValidateAccessToken validates an access token
func (s *AccessTokenService) ValidateAccessToken(token string) (*models.AccessToken, error) {
	if token == "" {
		return nil, &AccessTokenError{
			Code:        "invalid_token",
			Description: "token is required",
		}
	}

	// Remove "Bearer " prefix if present
	token = strings.TrimPrefix(token, "Bearer ")

	// Retrieve token from database
	accessToken, err := s.db.GetAccessToken(token)
	if err != nil {
		return nil, &AccessTokenError{
			Code:        "invalid_token",
			Description: "token not found",
		}
	}

	// Check if token is revoked
	if accessToken.Revoked {
		return nil, &AccessTokenError{
			Code:        "invalid_token",
			Description: "token has been revoked",
		}
	}

	// Check if token is expired
	if time.Now().After(accessToken.ExpiresAt) {
		return nil, &AccessTokenError{
			Code:        "expired_token",
			Description: "token has expired",
		}
	}

	return accessToken, nil
}

// RevokeAccessToken revokes an access token
func (s *AccessTokenService) RevokeAccessToken(token string) error {
	if token == "" {
		return &AccessTokenError{
			Code:        "invalid_token",
			Description: "token is required",
		}
	}

	// Remove "Bearer " prefix if present
	token = strings.TrimPrefix(token, "Bearer ")

	// Retrieve token from database
	accessToken, err := s.db.GetAccessToken(token)
	if err != nil {
		return &AccessTokenError{
			Code:        "invalid_token",
			Description: "token not found",
		}
	}

	// Mark token as revoked
	accessToken.Revoked = true
	if err := s.db.UpdateAccessToken(accessToken); err != nil {
		return &AccessTokenError{
			Code:        "server_error",
			Description: "failed to revoke token",
		}
	}

	return nil
}

// IntrospectToken validates and returns token information (RFC 7662)
func (s *AccessTokenService) IntrospectToken(token string) (map[string]any, error) {
	accessToken, err := s.ValidateAccessToken(token)
	if err != nil {
		// Return inactive token response
		return map[string]any{
			"active": false,
		}, nil
	}

	// Return active token information per RFC 7662 - 2.2.
	// "username" is intentionally omitted: the access token stores user_id (an opaque
	// identifier), not the human-readable username. Callers that need the username
	// should look it up separately using the "sub" claim.
	response := map[string]any{
		"active":     true,
		"scope":      strings.Join(accessToken.Scope, " "),
		"client_id":  accessToken.ClientID,
		"token_type": "Bearer",
		"exp":        accessToken.ExpiresAt.Unix(),
		"iat":        accessToken.CreatedAt.Unix(),
		"nbf":        accessToken.CreatedAt.Unix(), // RFC 7662: not-before ≥ issued-at
		"iss":        s.config.Issuer,
	}
	// Include "sub" only for user-bound tokens (not client-credentials tokens)
	if accessToken.UserID != "" {
		response["sub"] = accessToken.UserID
	}
	if len(s.config.Audience) > 0 {
		response["aud"] = s.config.Audience
	}
	return response, nil
}

// AccessTokenError represents an access token error
type AccessTokenError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func (e *AccessTokenError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}
