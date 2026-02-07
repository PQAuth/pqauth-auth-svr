package authorization

import (
	"context"
	"fmt"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
)

const (
	// ClientAssertionType is the standard value for client_assertion_type parameter
	// as defined in RFC 7523
	ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// IClientAssertionVerificationService defines the interface for client assertion verification operations
type IClientAssertionVerificationService interface {
	// Verify validates a client assertion JWT and returns the client ID if valid
	Verify(ctx context.Context, assertion string) (string, error)

	// VerifyWithClientID validates a client assertion JWT for a specific client ID
	// This is useful when you already know which client is authenticating
	VerifyWithClientID(ctx context.Context, assertion string, expectedClientID string) error

	// ValidateAssertionType checks if the provided assertion type matches the expected type
	ValidateAssertionType(assertionType string) bool

	// GetExpectedAssertionType returns the standard client assertion type constant
	GetExpectedAssertionType() string
}

// ClientAssertionVerificationService implements client assertion JWT verification for OAuth2
type ClientAssertionVerificationService struct {
	config    *models.ClientAssertionVerificationConfig
	jwtHelper jwt.JWTHelper
}

// NewClientAssertionVerificationService creates a new client assertion verification service
func NewClientAssertionVerificationService(jwtHelper jwt.JWTHelper, cfg *models.ClientAssertionVerificationConfig) (*ClientAssertionVerificationService, error) {
	if cfg == nil {
		return nil, &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "client assertion verification configuration is required",
		}
	}

	if err := validateClientAssertionVerificationConfig(cfg); err != nil {
		return nil, err
	}

	return &ClientAssertionVerificationService{
		config:    cfg,
		jwtHelper: jwtHelper,
	}, nil
}

// Verify validates a client assertion JWT and returns the client ID if valid
//
// This method performs comprehensive validation including:
//   - JWT signature verification using the client's registered public key
//   - Standard claim validation (exp, iat, nbf with clock tolerance)
//   - Required claim presence (iss, sub, aud, jti, exp, iat)
//   - Issuer and subject match (must be the same and represent the client ID)
//   - Audience validation (must match the configured token endpoint)
//   - Maximum assertion age validation (prevents use of old assertions)
//   - Optional JTI uniqueness validation (prevents replay attacks)
//
// Returns the client ID (extracted from 'iss' claim) if the assertion is valid,
// or an error describing why the assertion is invalid.
func (s *ClientAssertionVerificationService) Verify(ctx context.Context, assertion string) (string, error) {
	if assertion == "" {
		return "", &models.AssertionError{
			Code:        "invalid_request",
			Description: "client_assertion is required",
		}
	}

	// First, decode the assertion without verification to extract the client ID
	// This is safe because we only use it to look up the verification key
	decodedJWT, err := s.jwtHelper.Decode(assertion)
	if err != nil {
		return "", &models.AssertionError{
			Code:        "invalid_client",
			Description: fmt.Sprintf("failed to decode client assertion: %v", err),
		}
	}

	// Extract and validate issuer claim (client ID)
	clientID := decodedJWT.Payload.Issuer
	if clientID == "" {
		return "", &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'iss' claim",
		}
	}

	// Get the verification key for this client
	verificationKey, err := s.config.GetVerificationKey(clientID)
	if err != nil {
		return "", err
	}

	// Create validation options
	validationOptions := &jwt.ValidationOptions{
		Audience:       []string{s.config.Audience},
		ClockTolerance: s.config.GetClockTolerance(),
		MaxAge:         s.config.GetMaxAssertionAge(),
		RequireExp:     true,
		RequireIat:     true,
		Algorithms:     s.config.AllowedAlgorithms,
	}

	// Verify the JWT signature and validate claims
	verifiedJWT, err := s.jwtHelper.Verify(assertion, verificationKey, validationOptions)
	if err != nil {
		return "", &models.AssertionError{
			Code:        "invalid_client",
			Description: fmt.Sprintf("client assertion verification failed: %v", err),
		}
	}

	// Validate required claims according to RFC 7523
	if err := s.validateRequiredClaims(verifiedJWT); err != nil {
		return "", err
	}

	// Validate JTI if required
	if s.config.RequireJTI || s.config.JTIValidator != nil {
		if err := s.validateJTI(verifiedJWT.Payload.JWTID); err != nil {
			return "", err
		}
	}

	return clientID, nil
}

// VerifyWithClientID validates a client assertion JWT for a specific client ID
//
// This method is useful when you already know which client is authenticating
// (e.g., from a client_id parameter in the request). It performs the same
// validation as Verify() but also ensures the assertion was issued by the
// expected client.
//
// Returns nil if the assertion is valid for the specified client,
// or an error describing why the assertion is invalid.
func (s *ClientAssertionVerificationService) VerifyWithClientID(ctx context.Context, assertion string, expectedClientID string) error {
	if expectedClientID == "" {
		return &models.AssertionError{
			Code:        "invalid_request",
			Description: "expected client_id is required",
		}
	}

	clientID, err := s.Verify(ctx, assertion)
	if err != nil {
		return err
	}

	if clientID != expectedClientID {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: fmt.Sprintf("client_id mismatch: expected %s, got %s", expectedClientID, clientID),
		}
	}

	return nil
}

// ValidateAssertionType checks if the provided assertion type matches the expected type
//
// According to RFC 7523, the client_assertion_type parameter must be set to
// "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" for JWT bearer assertions.
//
// Returns true if the assertion type is valid, false otherwise.
func (s *ClientAssertionVerificationService) ValidateAssertionType(assertionType string) bool {
	return assertionType == ClientAssertionType
}

// GetExpectedAssertionType returns the standard client assertion type constant
// This is a convenience method for users who need the type value separately
func (s *ClientAssertionVerificationService) GetExpectedAssertionType() string {
	return ClientAssertionType
}

// validateRequiredClaims validates that all required claims are present and valid
// according to RFC 7523 Section 3
func (s *ClientAssertionVerificationService) validateRequiredClaims(verifiedJWT *jwt.JWT) error {
	payload := verifiedJWT.Payload

	// Validate 'iss' (issuer) claim is present
	if payload.Issuer == "" {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'iss' claim",
		}
	}

	// Validate 'sub' (subject) claim is present
	if payload.Subject == "" {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'sub' claim",
		}
	}

	// Validate 'iss' and 'sub' match (both must be the client ID)
	// According to RFC 7523, for client authentication, iss and sub MUST be the same
	if payload.Issuer != payload.Subject {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: fmt.Sprintf("'iss' and 'sub' claims must match: iss=%s, sub=%s", payload.Issuer, payload.Subject),
		}
	}

	// Validate 'aud' (audience) claim is present and matches
	// The JWT helper already validates this, but we double-check for clarity
	if len(payload.Audience) == 0 {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'aud' claim",
		}
	}

	// Validate audience matches the configured token endpoint
	found := false
	for _, aud := range payload.Audience {
		if aud == s.config.Audience {
			found = true
			break
		}
	}
	if !found {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: fmt.Sprintf("invalid 'aud' claim: expected %s", s.config.Audience),
		}
	}

	// Validate 'exp' (expiration) claim is present
	// The JWT helper already validates expiration, but we check presence
	if payload.ExpiresAt == nil {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'exp' claim",
		}
	}

	// Validate 'iat' (issued at) claim is present
	// The JWT helper already validates this with MaxAge, but we check presence
	if payload.IssuedAt == nil {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'iat' claim",
		}
	}

	return nil
}

// validateJTI validates the JWT ID (jti) claim for uniqueness
// This helps prevent replay attacks when combined with JTI tracking
func (s *ClientAssertionVerificationService) validateJTI(jti string) error {
	// Check if JTI is required
	if s.config.RequireJTI && jti == "" {
		return &models.AssertionError{
			Code:        "invalid_client",
			Description: "client assertion missing required 'jti' claim",
		}
	}

	// If JTI validator is configured, check if the JTI is valid (not used before)
	if s.config.JTIValidator != nil && jti != "" {
		valid, err := s.config.JTIValidator(jti)
		if err != nil {
			return &models.AssertionError{
				Code:        "server_error",
				Description: fmt.Sprintf("failed to validate jti: %v", err),
			}
		}
		if !valid {
			return &models.AssertionError{
				Code:        "invalid_client",
				Description: "client assertion 'jti' has already been used (replay attack detected)",
			}
		}
	}

	return nil
}

// validateClientAssertionVerificationConfig validates the verification configuration
func validateClientAssertionVerificationConfig(cfg *models.ClientAssertionVerificationConfig) error {
	if cfg.Audience == "" {
		return &models.AssertionError{
			Code:        "invalid_configuration",
			Description: "audience is required",
		}
	}

	if cfg.VerificationKeys == nil {
		cfg.VerificationKeys = make(map[string]*jwt.VerificationKey)
	}

	return nil
}
