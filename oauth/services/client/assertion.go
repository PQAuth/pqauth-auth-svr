package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
)

const (
	// ClientAssertionType is the standard value for client_assertion_type parameter
	// as defined in RFC 7523
	ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// IClientAssertionService defines the interface for client assertion operations
type IClientAssertionService interface {
	// Generate creates a new client assertion JWT
	Generate(ctx context.Context) (string, error)

	// GenerateParams generates both the assertion and the required OAuth2 parameters
	GenerateParams(ctx context.Context) (map[string]string, error)

	// GetAssertionType returns the standard client assertion type constant
	GetAssertionType() string
}

// ClientAssertionService implements client assertion JWT generation for OAuth2
type ClientAssertionService struct {
	jwtHelper jwt.JWTHelper
	config    *models.ClientAssertionConfig
}

// NewClientAssertionService creates a new client assertion service
func NewClientAssertionService(jwtHelper jwt.JWTHelper, cfg *models.ClientAssertionConfig) (*ClientAssertionService, error) {
	if cfg == nil {
		return nil, &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "client assertion configuration is required",
		}
	}

	if err := validateClientAssertionConfig(cfg); err != nil {
		return nil, err
	}

	return &ClientAssertionService{
		config:    cfg,
		jwtHelper: jwtHelper,
	}, nil
}

// Generate creates a new client assertion JWT
//
// The generated JWT contains the following claims:
//   - iss (issuer): The client's identifier
//   - sub (subject): The client's identifier (same as iss)
//   - aud (audience): The token endpoint URL
//   - exp (expiration): Current time + AssertionLifetime
//   - iat (issued at): Current time
//   - jti (JWT ID): Unique identifier for this assertion
//
// The JWT is signed using the configured signing key, which can use any algorithm
// including post-quantum signatures like ML-DSA-44, ML-DSA-65, ML-DSA-87, or SPHINCS+.
//
// Returns the signed JWT string that can be used as the client_assertion parameter
// in OAuth2 token requests.
func (s *ClientAssertionService) Generate(ctx context.Context) (string, error) {
	// Generate unique JWT ID
	jti, err := s.generateJTI()
	if err != nil {
		return "", &models.AssertionError{
			Code:        "server_error",
			Description: fmt.Sprintf("failed to generate JWT ID: %v", err),
		}
	}

	// Build the assertion payload with required claims
	payload := map[string]interface{}{
		"iss": s.config.GetIssuer(), // Issuer (client ID)
		"sub": s.config.ClientID,    // Subject (client ID)
		"aud": s.config.Audience,    // Audience (token endpoint)
		"jti": jti,                  // Unique identifier
	}

	// Add any additional custom claims
	for key, value := range s.config.AdditionalClaims {
		// Don't allow overriding required claims
		if key != "iss" && key != "sub" && key != "aud" && key != "exp" && key != "iat" && key != "jti" {
			payload[key] = value
		}
	}

	// Configure JWT options with expiration
	jwtOptions := &jwt.JWTOptions{
		ExpiresIn: s.config.GetAssertionLifetime(),
		// IssuedAt (iat) is automatically added by the JWT library
	}

	// Sign the assertion JWT
	assertion, err := s.jwtHelper.Sign(payload, s.config.SigningKey, jwtOptions)
	if err != nil {
		return "", &models.AssertionError{
			Code:        "server_error",
			Description: fmt.Sprintf("failed to sign client assertion: %v", err),
		}
	}

	return assertion, nil
}

// GenerateParams generates both the assertion and the required OAuth2 parameters
//
// Returns a map containing:
//   - client_assertion_type: The standard client assertion type constant
//   - client_assertion: The signed JWT assertion
//
// These parameters should be included in the OAuth2 token request body.
//
// Example usage:
//
//	params, err := service.GenerateParams(ctx)
//	// params = map[string]string{
//	//   "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
//	//   "client_assertion": "eyJhbGciOiJNTC1EU0EtNDQi..."
//	// }
func (s *ClientAssertionService) GenerateParams(ctx context.Context) (map[string]string, error) {
	assertion, err := s.Generate(ctx)
	if err != nil {
		return nil, err
	}

	return map[string]string{
		"client_assertion_type": ClientAssertionType,
		"client_assertion":      assertion,
	}, nil
}

// GetAssertionType returns the standard client assertion type constant
// This is a convenience method for users who need the type value separately
func (s *ClientAssertionService) GetAssertionType() string {
	return ClientAssertionType
}

// generateJTI generates a unique JWT ID
// Uses the configured JTIGenerator if available, otherwise generates a random hex string
func (s *ClientAssertionService) generateJTI() (string, error) {
	if s.config.JTIGenerator != nil {
		return s.config.JTIGenerator()
	}

	// Default: generate 16 random bytes and encode as hex (32 characters)
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	return hex.EncodeToString(bytes), nil
}

// validateClientAssertionConfig validates the client assertion configuration
func validateClientAssertionConfig(cfg *models.ClientAssertionConfig) error {
	if cfg.ClientID == "" {
		return &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "client_id is required",
		}
	}

	if cfg.Audience == "" {
		return &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "audience is required",
		}
	}

	if cfg.SigningKey == nil {
		return &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "signing_key is required",
		}
	}

	return nil
}
