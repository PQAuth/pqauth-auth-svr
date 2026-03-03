package oauth

import (
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-auth-svr/oauth/config"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/authorization"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/client"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/refresh"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/user"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// OauthHandler is the main handler for OAuth 2.0 operations
// It orchestrates all OAuth services and provides a unified interface
type OauthHandler struct {
	// Configuration
	config *config.OAuthConfig

	// Database and cache
	db    interfaces.IPersistentDB
	cache interfaces.ICacheDB

	// JWT components
	jwt        jwt.JWTHelper
	jwks       jwt.JWKSManager
	signingKey *jwt.SigningKey

	// OAuth services
	clientService          client.IClientService
	userService            user.IUserService
	pkceService            authorization.IPKCEService
	accessTokenService     access.IAccessTokenService
	refreshTokenService    refresh.IRefreshTokenService
	clientAssertionService authorization.IClientAssertionVerificationService

	// Cryptography
	hasher cryptography.Hasher
	crypto cryptography.CryptoHelper
}

// NewOAuthHandler creates a new OAuth handler with the given configuration
func NewOAuthHandler(
	cfg *config.OAuthConfig,
	database interfaces.IPersistentDB,
	cache interfaces.ICacheDB,
	jwtHelper jwt.JWTHelper,
	jwksManager jwt.JWKSManager,
) (*OauthHandler, error) {
	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// Initialize cryptography components
	hasher := &cryptography.DefaultHasher{}
	cryptoHelper := &cryptography.DefaultCryptoHelper{}

	// Initialize services
	clientService := client.NewClientService(database, cfg)
	userService := user.NewUserService(database, hasher)

	pkceConfig := &authorization.PKCEConfig{
		AuthCodeDuration: cfg.AuthCodeDuration,
		AuthCodeLength:   32,
		RequirePKCE:      cfg.RequirePKCE,
		AllowedMethods:   cfg.AllowedCodeChallengeMethods,
	}
	pkceService := authorization.NewPKCEService(database, cache, hasher, cryptoHelper, pkceConfig)

	accessConfig := &access.AccessTokenConfig{
		TokenDuration: cfg.AccessTokenDuration,
		Issuer:        cfg.Issuer,
		Audience:      cfg.Audience,
	}
	accessTokenService := access.NewAccessTokenService(database, cache, jwtHelper, accessConfig)

	refreshConfig := &refresh.RefreshTokenConfig{
		TokenDuration:     cfg.RefreshTokenDuration,
		RotateOnUse:       cfg.AllowRefreshToken,
		RevokeOldToken:    cfg.RevokeOldRefreshToken,
		RevokeTokenFamily: true,
		TokenIDLength:     32,
	}
	refreshTokenService := refresh.NewRefreshTokenService(database, cache, cryptoHelper, refreshConfig)

	// Initialize client assertion verification service
	// Note: VerificationKeys should be populated by registering client public keys
	clientAssertionVerificationConfig := &models.ClientAssertionVerificationConfig{
		Audience:          cfg.Issuer + "/oauth2/token", // Default token endpoint
		VerificationKeys:  make(map[string]*jwt.VerificationKey),
		MaxAssertionAge:   5 * time.Minute,
		ClockTolerance:    30 * time.Second,
		RequireJTI:        true,
		AllowedAlgorithms: cfg.AllowedAlgorithms,
	}
	clientAssertionService, err := authorization.NewClientAssertionVerificationService(jwtHelper, clientAssertionVerificationConfig)
	if err != nil {
		return nil, err
	}

	return &OauthHandler{
		config:                 cfg,
		db:                     database,
		cache:                  cache,
		jwt:                    jwtHelper,
		jwks:                   jwksManager,
		signingKey:             nil, // Deprecated - use config.SigningKeys instead
		clientService:          clientService,
		userService:            userService,
		pkceService:            pkceService,
		accessTokenService:     accessTokenService,
		refreshTokenService:    refreshTokenService,
		clientAssertionService: clientAssertionService,
		hasher:                 hasher,
		crypto:                 cryptoHelper,
	}, nil
}

// AuthorizeEndpoint handles the authorization request (Step 1 of OAuth flow)
// This creates an authorization code that can be exchanged for tokens
func (h *OauthHandler) AuthorizeEndpoint(params *models.AuthorizationCodeRequestParams, userID string) (*models.AuthorizationCodeRequest, error) {
	// Validate client
	client, err := h.clientService.GetClient(params.ClientID)
	if err != nil {
		return nil, err
	}

	// Validate redirect URI
	if !h.clientService.ValidateRedirectURI(client, params.RedirectURI) {
		return nil, utils.NewInvalidRequestError("invalid redirect_uri")
	}

	// Validate response type
	if params.ResponseType != "code" {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorUnsupportedResponseType,
			Description: "only 'code' response type is supported",
		}
	}

	// Validate state parameter if required
	if h.config.RequireState && params.State == "" {
		return nil, utils.NewInvalidRequestError("state parameter is required")
	}

	// Parse and validate scope
	if params.Scope == "" && len(h.config.DefaultScopes) > 0 {
		params.Scope = strings.Join(h.config.DefaultScopes, " ")
	}

	// Generate authorization code with PKCE
	authCode, err := h.pkceService.GenerateAuthorizationCode(params, userID)
	if err != nil {
		return nil, err
	}

	return authCode, nil
}

// TokenEndpoint handles the token request (Step 2 of OAuth flow)
// This exchanges an authorization code for access and refresh tokens
func (h *OauthHandler) TokenEndpoint(params *models.TokenRequestParams) (map[string]any, error) {
	// Validate grant type
	if params.GrantType != "authorization_code" && params.GrantType != "refresh_token" {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorUnsupportedGrantType,
			Description: "only 'authorization_code' and 'refresh_token' grant types are supported",
		}
	}

	if params.GrantType == "authorization_code" {
		return h.handleAuthorizationCodeGrant(params)
	}

	return h.handleRefreshTokenGrant(params)
}

// handleAuthorizationCodeGrant handles the authorization code grant flow
func (h *OauthHandler) handleAuthorizationCodeGrant(params *models.TokenRequestParams) (map[string]any, error) {
	// Validate client
	client, err := h.clientService.ValidateClient(params.ClientID, "")
	if err != nil {
		return nil, err
	}

	// Validate authorization code
	authCode, err := h.pkceService.ValidateAuthorizationCode(params.Code, params.ClientID, params.RedirectURI)
	if err != nil {
		return nil, err
	}

	// Validate PKCE code verifier
	if err := h.pkceService.ValidateCodeVerifier(authCode, params.CodeVerifier); err != nil {
		return nil, err
	}

	// Mark authorization code as used
	if err := h.pkceService.MarkAuthorizationCodeAsUsed(authCode.AuthCode); err != nil {
		return nil, utils.NewInvalidGrantError("failed to mark authorization code as used")
	}

	// Parse scope
	scope := strings.Fields(authCode.Scope)

	// Get default signing key from config
	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	// Generate access token
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		client.ID,
		authCode.UserID,
		scope,
		defaultKey.Key,
	)
	if err != nil {
		return nil, err
	}

	// Build response
	response := map[string]any{
		"access_token": accessToken.Token,
		"token_type":   accessToken.TokenType,
		"expires_in":   accessToken.ExpiresIn,
		"scope":        strings.Join(accessToken.Scope, " "),
	}

	// Add refresh token if enabled
	if h.config.AllowRefreshToken {
		refreshToken, err := h.refreshTokenService.GenerateRefreshToken(
			client.ID,
			authCode.UserID,
			scope,
		)
		if err == nil {
			response["refresh_token"] = refreshToken.TokenId
		}
	}

	return response, nil
}

// handleRefreshTokenGrant handles the refresh token grant flow
func (h *OauthHandler) handleRefreshTokenGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if params.RefreshToken == "" {
		return nil, utils.NewInvalidRequestError("refresh_token is required")
	}

	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Validate client
	if _, err := h.clientService.ValidateClient(params.ClientID, ""); err != nil {
		return nil, err
	}

	// Validate and rotate refresh token
	newRefreshToken, err := h.refreshTokenService.RotateRefreshToken(params.RefreshToken)
	if err != nil {
		return nil, err
	}

	// Ensure the refresh token belongs to this client
	if newRefreshToken.ClientID != params.ClientID {
		return nil, utils.NewInvalidGrantError("refresh token was not issued to this client")
	}

	// Get default signing key from config
	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	// Issue new access token using the refresh token's claims
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		newRefreshToken.ClientID,
		newRefreshToken.UserID,
		newRefreshToken.Scope,
		defaultKey.Key,
	)
	if err != nil {
		return nil, err
	}

	response := map[string]any{
		"access_token":  accessToken.Token,
		"token_type":    accessToken.TokenType,
		"expires_in":    accessToken.ExpiresIn,
		"scope":         strings.Join(accessToken.Scope, " "),
		"refresh_token": newRefreshToken.TokenId,
	}

	return response, nil
}

// IntrospectToken validates and returns information about a token (RFC 7662)
func (h *OauthHandler) IntrospectToken(token string) (map[string]any, error) {
	return h.accessTokenService.IntrospectToken(token)
}

// RevokeToken revokes an access or refresh token (RFC 7009)
func (h *OauthHandler) RevokeToken(token, tokenTypeHint string) error {
	// Try to revoke as access token first
	if tokenTypeHint == "" || tokenTypeHint == "access_token" {
		if err := h.accessTokenService.RevokeAccessToken(token); err == nil {
			return nil
		}
	}

	// Try to revoke as refresh token
	if tokenTypeHint == "" || tokenTypeHint == "refresh_token" {
		return h.refreshTokenService.RevokeRefreshToken(token)
	}

	return nil
}

// ValidateAccessToken validates an access token and returns token information
func (h *OauthHandler) ValidateAccessToken(token string) (*models.AccessToken, error) {
	return h.accessTokenService.ValidateAccessToken(token)
}

// GetClient retrieves a client by ID
func (h *OauthHandler) GetClient(clientID string) (*models.Client, error) {
	return h.clientService.GetClient(clientID)
}

// GetUser retrieves a user by ID
func (h *OauthHandler) GetUser(userID string) (*models.User, error) {
	return h.userService.GetUser(userID)
}

// AuthenticateUser authenticates a user with username and password
func (h *OauthHandler) AuthenticateUser(username, password string) (*models.User, error) {
	return h.userService.AuthenticateUser(username, password)
}

// ValidateClientAssertion validates a client assertion JWT
// This is used by the authorization server to validate JWT-based client authentication (RFC 7523)
//
// The assertion is validated against the following criteria:
//   - Signature is valid using the client's registered public key
//   - iss (issuer) matches the client_id
//   - sub (subject) matches the client_id
//   - aud (audience) matches the token endpoint
//   - exp (expiration) is not in the past
//   - nbf (not before) is not in the future (if present)
//
// Returns the validated client if successful, error otherwise
func (h *OauthHandler) ValidateClientAssertion(clientID, assertion, tokenEndpoint string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	if assertion == "" {
		return nil, utils.NewInvalidClientError("client_assertion is required")
	}

	// Get the client to retrieve their information
	client, err := h.clientService.GetClient(clientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("invalid client")
	}

	// For validation, we need to use the JWKS manager or a verification key
	// We'll use VerifyWithJWKS which will automatically select the correct key based on kid
	validationOpts := &jwt.ValidationOptions{
		Issuer:     clientID,                // Expected issuer (must match client_id)
		Subject:    clientID,                // Expected subject (must match client_id)
		Audience:   []string{tokenEndpoint}, // Expected audience (token endpoint)
		RequireExp: true,                    // Require expiration claim
		RequireNbf: false,                   // Not before is optional
		RequireIat: false,                   // Issued at is optional
	}

	// Verify the JWT signature and parse claims
	// The JWT library will automatically validate:
	// - Signature using the appropriate key from JWKS
	// - Issuer matches clientID (from ValidationOptions)
	// - Subject matches clientID (from ValidationOptions)
	// - Audience contains tokenEndpoint (from ValidationOptions)
	// - Expiration is not in the past (RequireExp: true)
	_, err = h.jwt.VerifyWithJWKS(assertion, h.jwks, validationOpts)
	if err != nil {
		return nil, utils.NewInvalidClientError("invalid client assertion: " + err.Error())
	}

	// All validations passed, return the authenticated client
	return client, nil
}
