package config

import (
	"fmt"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// JWTKeyConfig represents a signing key configuration with algorithm
type JWTKeyConfig struct {
	KeyID     string          // Key identifier (kid in JWT header)
	Algorithm string          // Algorithm: "RS256", "ES256", "ML-DSA-65", etc.
	Key       *jwt.SigningKey // The actual signing key
	IsDefault bool            // Whether this is the default key for signing
}

// OAuthConfig holds all configuration settings for the OAuth handler
type OAuthConfig struct {
	// Token configuration
	AccessTokenDuration  time.Duration // Default: 1 hour
	RefreshTokenDuration time.Duration // Default: 30 days
	AuthCodeDuration     time.Duration // Default: 10 minutes

	// Issuer information
	Issuer   string   // e.g., "https://auth.example.com"
	Audience []string // Token audience (optional)

	// JWT configuration - Multiple keys/algorithms support
	SigningKeys       []*JWTKeyConfig // Multiple signing keys for different algorithms
	DefaultKeyID      string          // Default key ID to use if not specified
	AllowedAlgorithms []string        // Algorithms allowed for token verification

	// Algorithm negotiation policy
	//
	// AlgorithmPreferenceOrder is the server's ranked list of signing algorithms used
	// during negotiation (most-preferred first).  When a client sends supported_algs,
	// the server walks this list and picks the first algorithm the client also supports.
	// If empty, AllowedAlgorithms is used as the preference order.
	AlgorithmPreferenceOrder []string

	// PQCRequired, when true, means the server will only issue tokens using a
	// post-quantum algorithm.  Token requests that cannot negotiate a PQC algorithm
	// (because the client only supports classical algorithms) will be rejected with
	// an error.  Use this to enforce a "PQC-only" deployment policy.
	PQCRequired bool

	// StrictAlgNegotiation, when true, rejects token requests where the client
	// sends supported_algs but none of them intersect with the server's preference
	// order.  When false (default), the server silently falls back to its default
	// algorithm instead of returning an error.
	StrictAlgNegotiation bool

	// PKCE configuration
	RequirePKCE                 bool     // Require PKCE for all clients
	AllowedCodeChallengeMethods []string // Default: ["S256", "plain"]

	// Security settings
	RequireState          bool // Require state parameter for CSRF protection
	AllowPublicClients    bool // Allow public clients without client_secret
	AllowRefreshToken     bool // Issue refresh tokens in token responses
	RotateRefreshToken    bool // Rotate refresh token on each use (default: true)
	RevokeOldRefreshToken bool // Revoke old refresh token on rotation (default: true)

	// Scope configuration
	DefaultScopes []string // Default scopes when none requested

	// Token settings
	IncludeRefreshTokenInResponse bool   // Include refresh token in token response
	AccessTokenType               string // Token type: "Bearer" (default), "JWT", etc.

	// Additional configuration
	MaxAuthCodeRetries int // Max retries for authorization code validation

	// Device Authorization Grant (RFC 8628)
	DeviceCodeDuration   time.Duration // Lifetime of a device code. Default: 15 minutes
	DeviceCodeInterval   int64         // Minimum polling interval in seconds. Default: 5
	DeviceUserCodeLength int           // Length of user-facing code. Default: 8
	VerificationURI      string        // URI where user completes device authorization

	// JWT Bearer Grant (RFC 7523 - 2.1)
	AllowJWTBearerGrant bool     // Enable the JWT bearer grant type
	JWTBearerAudience   []string // Expected audience in incoming bearer JWTs (defaults to Issuer)

	// Pushed Authorization Requests (RFC 9126)
	AllowPAR              bool          // Enable the PAR endpoint (POST /oauth/par)
	PARRequestURILifetime time.Duration // Lifetime of a pushed request_uri. Default: 60 seconds
	RequirePAR            bool          // When true, the authorization endpoint ONLY accepts request_uri (not inline params)

	// Token Exchange (RFC 8693)
	AllowTokenExchange bool // Enable the urn:ietf:params:oauth:grant-type:token-exchange grant

	// OpenID Connect (OIDC Core 1.0)
	OIDCEnabled         bool          // Enable OIDC features (UserInfo endpoint, ID Token in token response)
	OIDCIDTokenDuration time.Duration // How long an ID Token is valid; defaults to AccessTokenDuration
}

// DefaultOAuthConfig returns a configuration with secure default values
func DefaultOAuthConfig() *OAuthConfig {
	return &OAuthConfig{
		AccessTokenDuration:  time.Hour,
		RefreshTokenDuration: 30 * 24 * time.Hour,
		AuthCodeDuration:     10 * time.Minute,

		RequirePKCE:                 true,
		AllowedCodeChallengeMethods: []string{"S256"},

		RequireState:          true,
		AllowPublicClients:    true,
		AllowRefreshToken:     true,
		RotateRefreshToken:    true,
		RevokeOldRefreshToken: true,

		DefaultScopes:                 []string{"openid"},
		MaxAuthCodeRetries:            3,
		IncludeRefreshTokenInResponse: true,
		AccessTokenType:               "Bearer",

		SigningKeys:       []*JWTKeyConfig{},
		AllowedAlgorithms: []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},

		// Default negotiation preference: PQC algorithms first, then classical fallbacks.
		// Operators can override this to change the priority ordering.
		AlgorithmPreferenceOrder: []string{
			"ML-DSA-87", "ML-DSA-65", "ML-DSA-44",
			"SLH-DSA-SHA2-128f",
			"Falcon-1024-Compressed", "Falcon-512-Compressed",
			"EdDSA", "ES256", "ES384", "ES512",
			"PS256", "RS256", "RS384", "RS512",
		},
		PQCRequired: false, // Classical fallback allowed by default

		DeviceCodeDuration:   15 * time.Minute,
		DeviceCodeInterval:   5,
		DeviceUserCodeLength: 8,

		AllowJWTBearerGrant: false,

		AllowPAR:              false,
		PARRequestURILifetime: 60 * time.Second,
		RequirePAR:            false,

		AllowTokenExchange: false,

		OIDCEnabled:         true, // OIDC support is on by default when openid scope is used
		OIDCIDTokenDuration: 0,    // 0 means inherit AccessTokenDuration
	}
}

// Validate checks if the configuration is valid
func (c *OAuthConfig) Validate() error {
	if c.Issuer == "" {
		return &utils.OAuthError{
			Code:        "invalid_configuration",
			Description: "issuer is required",
		}
	}

	if c.AccessTokenDuration <= 0 {
		return &utils.OAuthError{
			Code:        "invalid_configuration",
			Description: "access token duration must be positive",
		}
	}

	if c.AuthCodeDuration <= 0 {
		return &utils.OAuthError{
			Code:        "invalid_configuration",
			Description: "authorization code duration must be positive",
		}
	}

	if len(c.SigningKeys) == 0 {
		return &utils.OAuthError{
			Code:        "invalid_configuration",
			Description: "at least one signing key is required",
		}
	}

	// Validate default key exists
	if c.DefaultKeyID != "" {
		found := false
		for _, key := range c.SigningKeys {
			if key.KeyID == c.DefaultKeyID {
				found = true
				break
			}
		}
		if !found {
			return &utils.OAuthError{
				Code:        "invalid_configuration",
				Description: "default key ID not found in signing keys",
			}
		}
	}

	// Ensure at least one key is marked as default
	hasDefault := false
	for _, key := range c.SigningKeys {
		if key.IsDefault {
			hasDefault = true
			break
		}
	}
	if !hasDefault && len(c.SigningKeys) > 0 {
		c.SigningKeys[0].IsDefault = true
	}

	// Validate that every signing key's algorithm is in AllowedAlgorithms.
	// A key that uses an unallowed algorithm would be used for signing but
	// rejected during verification, causing all issued tokens to be invalid.
	if len(c.AllowedAlgorithms) > 0 {
		allowedSet := make(map[string]bool, len(c.AllowedAlgorithms))
		for _, alg := range c.AllowedAlgorithms {
			allowedSet[alg] = true
		}
		for _, key := range c.SigningKeys {
			if !allowedSet[key.Algorithm] {
				return &utils.OAuthError{
					Code:        "invalid_configuration",
					Description: fmt.Sprintf("signing key %q uses algorithm %q which is not in AllowedAlgorithms", key.KeyID, key.Algorithm),
				}
			}
		}
	}

	return nil
}

// GetDefaultSigningKey returns the default signing key
func (c *OAuthConfig) GetDefaultSigningKey() *JWTKeyConfig {
	// First try DefaultKeyID
	if c.DefaultKeyID != "" {
		for _, key := range c.SigningKeys {
			if key.KeyID == c.DefaultKeyID {
				return key
			}
		}
	}

	// Then try IsDefault flag
	for _, key := range c.SigningKeys {
		if key.IsDefault {
			return key
		}
	}

	// Fallback to first key
	if len(c.SigningKeys) > 0 {
		return c.SigningKeys[0]
	}

	return nil
}

// GetSigningKey returns a signing key by key ID
func (c *OAuthConfig) GetSigningKey(keyID string) *JWTKeyConfig {
	for _, key := range c.SigningKeys {
		if key.KeyID == keyID {
			return key
		}
	}
	return nil
}

// GetSigningKeyByAlgorithm returns the first signing key that matches the algorithm
func (c *OAuthConfig) GetSigningKeyByAlgorithm(algorithm string) *JWTKeyConfig {
	for _, key := range c.SigningKeys {
		if key.Algorithm == algorithm {
			return key
		}
	}
	return nil
}

// DiscoveryEndpoints holds the URL paths for each OAuth/OIDC endpoint.
// Pass an instance to OauthHandler.DiscoveryEndpoint() to generate the server metadata document.
// Leave a field empty to omit the corresponding entry from the discovery document.
type DiscoveryEndpoints struct {
	// AuthorizationEndpoint is the URL of the authorization endpoint (e.g. "/oauth2/authorize").
	AuthorizationEndpoint string

	// TokenEndpoint is the URL of the token endpoint (e.g. "/oauth2/token").
	TokenEndpoint string

	// JwksEndpoint is the URL of the JWKS endpoint (e.g. "/oauth2/jwks").
	JwksEndpoint string

	// IntrospectionEndpoint is the URL of the introspection endpoint (RFC 7662).
	IntrospectionEndpoint string

	// RevocationEndpoint is the URL of the revocation endpoint (RFC 7009).
	RevocationEndpoint string

	// UserinfoEndpoint is the URL of the OIDC UserInfo endpoint (OIDC Core - 5.3).
	UserinfoEndpoint string

	// DeviceAuthorizationEndpoint is the URL of the device authorization endpoint (RFC 8628).
	DeviceAuthorizationEndpoint string

	// RegistrationEndpoint is the URL of the dynamic client registration endpoint (RFC 7591).
	RegistrationEndpoint string

	// PushedAuthorizationEndpoint is the URL of the PAR endpoint (RFC 9126).
	PushedAuthorizationEndpoint string
}

// preferenceOrder returns AlgorithmPreferenceOrder when set, otherwise AllowedAlgorithms.
func (c *OAuthConfig) preferenceOrder() []string {
	if len(c.AlgorithmPreferenceOrder) > 0 {
		return c.AlgorithmPreferenceOrder
	}
	return c.AllowedAlgorithms
}

// NegotiateSigningKey selects the best signing key using the three-level priority hierarchy:
//
//  1. supportedAlgs (per-request client declaration, e.g. from supported_algs param)
//  2. clientRegisteredAlg (per-client registered preference, e.g. Client.TokenSigningAlg)
//  3. server AlgorithmPreferenceOrder / AllowedAlgorithms (global default)
//
// Returns the matching JWTKeyConfig, or nil when no key can be found.
//
// When PQCRequired is true and the negotiated algorithm is not post-quantum, nil is
// returned so the caller can respond with an appropriate error.
func (c *OAuthConfig) NegotiateSigningKey(supportedAlgs []string, clientRegisteredAlg string) *JWTKeyConfig {
	serverOrder := c.preferenceOrder()

	// --- Level 1: per-request supported_algs --------------------------------
	if len(supportedAlgs) > 0 {
		alg, ok := cryptography.NegotiateAlgorithm(serverOrder, supportedAlgs)
		if ok {
			if c.PQCRequired && !cryptography.IsPQCAlgorithm(alg) {
				return nil // PQC enforcement: classical result rejected
			}
			if key := c.GetSigningKeyByAlgorithm(alg); key != nil {
				return key
			}
		}
		// No intersection — in strict mode, reject immediately instead of
		// silently falling back to a server-chosen algorithm.
		if c.StrictAlgNegotiation {
			return nil
		}
		// Lenient mode: fall through to lower-priority levels (best-effort).
	}

	// --- Level 2: per-client registered algorithm ---------------------------
	if clientRegisteredAlg != "" {
		if key := c.GetSigningKeyByAlgorithm(clientRegisteredAlg); key != nil {
			if c.PQCRequired && !cryptography.IsPQCAlgorithm(clientRegisteredAlg) {
				return nil
			}
			return key
		}
	}

	// --- Level 3: server default --------------------------------------------
	key := c.GetDefaultSigningKey()
	if key == nil {
		return nil
	}
	if c.PQCRequired && !cryptography.IsPQCAlgorithm(key.Algorithm) {
		return nil
	}
	return key
}

// AddSigningKey adds a new signing key to the configuration
func (c *OAuthConfig) AddSigningKey(keyID, algorithm string, key *jwt.SigningKey, isDefault bool) {
	keyConfig := &JWTKeyConfig{
		KeyID:     keyID,
		Algorithm: algorithm,
		Key:       key,
		IsDefault: isDefault,
	}

	// If this is the default, unmark others
	if isDefault {
		for _, k := range c.SigningKeys {
			k.IsDefault = false
		}
	}

	c.SigningKeys = append(c.SigningKeys, keyConfig)

	// Set as default key ID if it's the default
	if isDefault {
		c.DefaultKeyID = keyID
	}
}
