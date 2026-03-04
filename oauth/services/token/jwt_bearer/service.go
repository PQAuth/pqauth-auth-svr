// Package jwt_bearer implements the OAuth 2.0 JWT Bearer Grant (RFC 7523 - 2.1).
// A client presents a signed JWT assertion to obtain an access token.
// Two sub-cases are supported:
//   - Client acting as itself (iss == sub): analogous to client credentials
//   - Client acting on behalf of a user (iss != sub): client impersonates a user
package jwt_bearer

import (
	"fmt"

	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

const (
	// GrantType is the standard grant type URN for JWT bearer (RFC 7523)
	GrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// JWTBearerClaims holds the validated claims extracted from a JWT bearer assertion
type JWTBearerClaims struct {
	// Issuer is the client_id of the client presenting the assertion (iss claim)
	Issuer string
	// Subject is the entity the token is issued for (sub claim).
	// Equals Issuer when the client acts as itself; differs when impersonating a user.
	Subject string
	// IsClientOnly is true when Issuer == Subject (no user impersonation)
	IsClientOnly bool
	// Audience contains the intended recipients of the assertion (aud claim)
	Audience []string
	// Scope is populated from the token request, not from the JWT itself
	Scope []string
}

// IJWTBearerService defines the interface for JWT bearer assertion validation
type IJWTBearerService interface {
	// ValidateAssertion validates a JWT bearer assertion and returns the parsed claims.
	// The returned claims are used by the caller to issue an access token.
	ValidateAssertion(assertion string, expectedAudience []string) (*JWTBearerClaims, error)
}

// JWTBearerConfig holds configuration for the JWT bearer service
type JWTBearerConfig struct {
	// Audience is the expected audience of incoming bearer assertions (typically the token endpoint URL)
	Audience []string
	// AllowedAlgorithms restricts which signing algorithms are accepted
	AllowedAlgorithms []string
}

// JWTBearerService validates JWT bearer assertions
type JWTBearerService struct {
	jwtHelper   jwt.JWTHelper
	jwksManager jwt.JWKSManager
	config      *JWTBearerConfig
}

// NewJWTBearerService creates a new JWTBearerService
func NewJWTBearerService(jwtHelper jwt.JWTHelper, jwksManager jwt.JWKSManager, config *JWTBearerConfig) *JWTBearerService {
	if config == nil {
		config = &JWTBearerConfig{}
	}
	return &JWTBearerService{
		jwtHelper:   jwtHelper,
		jwksManager: jwksManager,
		config:      config,
	}
}

// ValidateAssertion validates a JWT bearer assertion (RFC 7523 - 3).
// It verifies the signature using JWKS, checks standard claims, and returns
// parsed claims for the caller to use when issuing an access token.
func (s *JWTBearerService) ValidateAssertion(assertion string, expectedAudience []string) (*JWTBearerClaims, error) {
	if assertion == "" {
		return nil, utils.NewInvalidRequestError("assertion is required")
	}

	audience := expectedAudience
	if len(audience) == 0 {
		audience = s.config.Audience
	}

	validationOpts := &jwt.ValidationOptions{
		Audience:   audience,
		RequireExp: true,
		RequireIat: true,
	}
	if len(s.config.AllowedAlgorithms) > 0 {
		validationOpts.Algorithms = s.config.AllowedAlgorithms
	}

	// Verify signature and standard claims using JWKS key selection
	parsedJWT, err := s.jwtHelper.VerifyWithJWKS(assertion, s.jwksManager, validationOpts)
	if err != nil {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidGrant,
			Description: fmt.Sprintf("invalid assertion: %s", err.Error()),
		}
	}

	issuer := parsedJWT.Payload.Issuer
	subject := parsedJWT.Payload.Subject

	if issuer == "" {
		return nil, utils.NewInvalidGrantError("assertion is missing iss claim")
	}
	if subject == "" {
		return nil, utils.NewInvalidGrantError("assertion is missing sub claim")
	}

	claims := &JWTBearerClaims{
		Issuer:       issuer,
		Subject:      subject,
		IsClientOnly: issuer == subject,
		Audience:     []string(parsedJWT.Payload.Audience),
	}

	return claims, nil
}
