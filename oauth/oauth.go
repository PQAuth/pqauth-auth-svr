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
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/device"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
	client_credentials "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/client_credentials"
	token_exchange "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/exchange"
	jwt_bearer "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/jwt_bearer"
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
	clientService             client.IClientService
	userService               user.IUserService
	pkceService               authorization.IPKCEService
	accessTokenService        access.IAccessTokenService
	refreshTokenService       refresh.IRefreshTokenService
	clientAssertionService    authorization.IClientAssertionVerificationService
	clientCredentialsService  client_credentials.IClientCredentialsService
	deviceService             device.IDeviceService
	jwtBearerService          jwt_bearer.IJWTBearerService
	parService                authorization.IPARService
	scopeService              authorization.IScopeService
	userInfoService           user.IUserInfoService
	tokenExchangeService      token_exchange.ITokenExchangeService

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

	// Client Credentials Grant (RFC 6749 §4.4)
	clientCredentialsService := client_credentials.NewClientCredentialsService(accessTokenService)

	// Device Authorization Grant (RFC 8628)
	deviceConfig := &device.DeviceConfig{
		CodeDuration:    cfg.DeviceCodeDuration,
		PollingInterval: cfg.DeviceCodeInterval,
		UserCodeLength:  cfg.DeviceUserCodeLength,
		VerificationURI: cfg.VerificationURI,
	}
	deviceService := device.NewDeviceService(database, cache, cryptoHelper, deviceConfig)

	// JWT Bearer Grant (RFC 7523 §2.1)
	jwtBearerAudience := cfg.JWTBearerAudience
	if len(jwtBearerAudience) == 0 {
		jwtBearerAudience = []string{cfg.Issuer}
	}
	jwtBearerConfig := &jwt_bearer.JWTBearerConfig{
		Audience:          jwtBearerAudience,
		AllowedAlgorithms: cfg.AllowedAlgorithms,
	}
	jwtBearerService := jwt_bearer.NewJWTBearerService(jwtHelper, jwksManager, jwtBearerConfig)

	// Scope validation service (RFC 6749 §3.3)
	scopeService := authorization.NewScopeService()

	// UserInfo service (OIDC Core §5.3)
	userInfoService := user.NewUserInfoService()

	// Pushed Authorization Requests (RFC 9126)
	parConfig := &authorization.PARConfig{
		RequestURILifetime: cfg.PARRequestURILifetime,
	}
	parService := authorization.NewPARService(database, cryptoHelper, parConfig)

	// Token Exchange (RFC 8693)
	exchangeConfig := &token_exchange.ExchangeConfig{
		Issuer: cfg.Issuer,
	}
	tokenExchangeService := token_exchange.NewTokenExchangeService(accessTokenService, exchangeConfig)

	return &OauthHandler{
		config:                   cfg,
		db:                       database,
		cache:                    cache,
		jwt:                      jwtHelper,
		jwks:                     jwksManager,
		signingKey:               nil, // Deprecated - use config.SigningKeys instead
		clientService:            clientService,
		userService:              userService,
		pkceService:              pkceService,
		accessTokenService:       accessTokenService,
		refreshTokenService:      refreshTokenService,
		clientAssertionService:   clientAssertionService,
		clientCredentialsService: clientCredentialsService,
		deviceService:            deviceService,
		jwtBearerService:         jwtBearerService,
		parService:               parService,
		scopeService:             scopeService,
		userInfoService:          userInfoService,
		tokenExchangeService:     tokenExchangeService,
		hasher:                   hasher,
		crypto:                   cryptoHelper,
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

// TokenEndpoint handles all token requests (Step 2 of OAuth flows).
// Supported grant types:
//   - authorization_code                                  (RFC 6749 §4.1)
//   - refresh_token                                       (RFC 6749 §6)
//   - client_credentials                                  (RFC 6749 §4.4)
//   - urn:ietf:params:oauth:grant-type:device_code        (RFC 8628)
//   - urn:ietf:params:oauth:grant-type:jwt-bearer         (RFC 7523 §2.1)
//   - urn:ietf:params:oauth:grant-type:token-exchange     (RFC 8693)
func (h *OauthHandler) TokenEndpoint(params *models.TokenRequestParams) (map[string]any, error) {
	// Validate that the client is permitted to use the requested grant type.
	// This check is skipped for device_code (validated by deviceService) and
	// jwt-bearer (client is identified via the assertion iss claim).
	if params.ClientID != "" &&
		params.GrantType != "urn:ietf:params:oauth:grant-type:device_code" &&
		params.GrantType != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		if err := h.validateClientGrantType(params.ClientID, params.GrantType); err != nil {
			return nil, err
		}
	}

	switch params.GrantType {
	case "authorization_code":
		return h.handleAuthorizationCodeGrant(params)
	case "refresh_token":
		return h.handleRefreshTokenGrant(params)
	case "client_credentials":
		return h.handleClientCredentialsGrant(params)
	case "urn:ietf:params:oauth:grant-type:device_code":
		return h.handleDeviceCodeGrant(params)
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		return h.handleJWTBearerGrant(params)
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		return h.handleTokenExchangeGrant(params)
	default:
		return nil, utils.NewUnsupportedGrantTypeError("unsupported grant_type: " + params.GrantType)
	}
}

// validateClientGrantType checks that the client is registered to use the given grant type.
// If the client has no GrantTypes registered, all grant types are permitted (open policy).
func (h *OauthHandler) validateClientGrantType(clientID, grantType string) error {
	c, err := h.clientService.GetClient(clientID)
	if err != nil {
		return nil // Let the individual handler return the proper error
	}
	if len(c.GrantTypes) == 0 {
		return nil // No restriction configured — allow all
	}
	for _, gt := range c.GrantTypes {
		if gt == grantType {
			return nil
		}
	}
	return &utils.OAuthError{
		Code:        utils.ErrorUnauthorizedClient,
		Description: "client is not authorized to use grant_type: " + grantType,
	}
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

// handleClientCredentialsGrant handles the Client Credentials Grant (RFC 6749 §4.4).
// No user is involved; the client authenticates with its own credentials and receives
// an access token representing the client itself.
func (h *OauthHandler) handleClientCredentialsGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Client credentials grant requires confidential client authentication
	client, err := h.clientService.ValidateClient(params.ClientID, params.ClientSecret)
	if err != nil {
		return nil, err
	}

	// Public clients are not permitted for client credentials (RFC 6749 §4.4)
	if h.clientService.IsPublicClient(client) {
		return nil, utils.NewInvalidClientError("public clients cannot use the client_credentials grant")
	}

	scope := strings.Fields(params.Scope)
	if len(scope) == 0 && len(h.config.DefaultScopes) > 0 {
		scope = h.config.DefaultScopes
	}

	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	accessToken, err := h.clientCredentialsService.GenerateToken(client.ID, scope, defaultKey.Key)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"access_token": accessToken.Token,
		"token_type":   accessToken.TokenType,
		"expires_in":   accessToken.ExpiresIn,
		"scope":        strings.Join(accessToken.Scope, " "),
	}, nil
}

// handleDeviceCodeGrant handles the Device Authorization Grant token exchange (RFC 8628 §3.4).
// The device polls this endpoint until the user completes the authorization at VerificationURI.
func (h *OauthHandler) handleDeviceCodeGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if params.DeviceCode == "" {
		return nil, utils.NewInvalidRequestError("device_code is required")
	}
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Validate client exists
	client, err := h.clientService.GetClient(params.ClientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	// Poll device authorization state — returns OAuthError if not yet ready
	dc, err := h.deviceService.PollDeviceToken(params.DeviceCode, client.ID)
	if err != nil {
		return nil, err
	}

	// User has authorized: issue tokens and mark device code as used
	scope := strings.Fields(dc.Scope)
	if len(scope) == 0 && len(h.config.DefaultScopes) > 0 {
		scope = h.config.DefaultScopes
	}

	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	accessToken, err := h.accessTokenService.GenerateAccessToken(client.ID, dc.UserID, scope, defaultKey.Key)
	if err != nil {
		return nil, err
	}

	response := map[string]any{
		"access_token": accessToken.Token,
		"token_type":   accessToken.TokenType,
		"expires_in":   accessToken.ExpiresIn,
		"scope":        strings.Join(accessToken.Scope, " "),
	}

	// Issue refresh token if enabled
	if h.config.AllowRefreshToken && dc.UserID != "" {
		refreshToken, err := h.refreshTokenService.GenerateRefreshToken(client.ID, dc.UserID, scope)
		if err == nil {
			response["refresh_token"] = refreshToken.TokenId
		}
	}

	// Mark device code as consumed
	dc.Used = true
	_ = h.db.UpdateDeviceCode(dc)

	return response, nil
}

// handleJWTBearerGrant handles the JWT Bearer Grant (RFC 7523 §2.1).
// The client presents a signed JWT assertion in exchange for an access token.
// Two modes:
//   - iss == sub: client acting as itself (no user lookup)
//   - iss != sub: client acting on behalf of a user (sub must be a valid user_id)
func (h *OauthHandler) handleJWTBearerGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if !h.config.AllowJWTBearerGrant {
		return nil, utils.NewUnsupportedGrantTypeError("jwt-bearer grant is not enabled")
	}

	if params.Assertion == "" {
		return nil, utils.NewInvalidRequestError("assertion is required")
	}

	// Derive token endpoint URL for audience validation
	tokenEndpoint := h.config.Issuer + "/oauth2/token"
	if len(h.config.JWTBearerAudience) > 0 {
		tokenEndpoint = h.config.JWTBearerAudience[0]
	}

	claims, err := h.jwtBearerService.ValidateAssertion(params.Assertion, []string{tokenEndpoint})
	if err != nil {
		return nil, err
	}

	// Verify the client (issuer) exists
	client, err := h.clientService.GetClient(claims.Issuer)
	if err != nil {
		return nil, utils.NewInvalidClientError("client identified by iss not found")
	}

	// Determine user subject
	userID := ""
	if !claims.IsClientOnly {
		// Client is impersonating a user — verify the user exists
		_, err := h.userService.GetUser(claims.Subject)
		if err != nil {
			return nil, utils.NewInvalidGrantError("user identified by sub not found")
		}
		userID = claims.Subject
	}

	scope := strings.Fields(params.Scope)
	if len(scope) == 0 && len(h.config.DefaultScopes) > 0 {
		scope = h.config.DefaultScopes
	}

	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	accessToken, err := h.accessTokenService.GenerateAccessToken(client.ID, userID, scope, defaultKey.Key)
	if err != nil {
		return nil, err
	}

	// JWT bearer grant does not issue refresh tokens (RFC 7523)
	return map[string]any{
		"access_token": accessToken.Token,
		"token_type":   accessToken.TokenType,
		"expires_in":   accessToken.ExpiresIn,
		"scope":        strings.Join(accessToken.Scope, " "),
	}, nil
}

// handleTokenExchangeGrant handles the Token Exchange grant (RFC 8693).
// Allows a client to present an existing token and receive a new token of potentially
// different scope, audience, or type.
func (h *OauthHandler) handleTokenExchangeGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if !h.config.AllowTokenExchange {
		return nil, utils.NewUnsupportedGrantTypeError("token-exchange grant is not enabled")
	}

	result, err := h.tokenExchangeService.ExchangeToken(params, params.ClientID)
	if err != nil {
		return nil, err
	}

	defaultKey := h.config.GetDefaultSigningKey()
	if defaultKey == nil {
		return nil, utils.NewInvalidRequestError("no signing key configured")
	}

	// Issue the actual signed access token using the parameters derived by the exchange service
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		result.AccessToken.ClientID,
		result.AccessToken.UserID,
		result.AccessToken.Scope,
		defaultKey.Key,
	)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"access_token":      accessToken.Token,
		"issued_token_type": result.IssuedTokenType,
		"token_type":        accessToken.TokenType,
		"expires_in":        accessToken.ExpiresIn,
		"scope":             strings.Join(accessToken.Scope, " "),
	}, nil
}

// DeviceAuthorizationEndpoint initiates a Device Authorization flow (RFC 8628 §3.1).
// The client receives a device_code and user_code; the user visits VerificationURI
// to complete authorization while the device polls TokenEndpoint.
func (h *OauthHandler) DeviceAuthorizationEndpoint(params *models.DeviceAuthorizationRequest) (*models.DeviceAuthorizationResponse, error) {
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Validate client exists
	if _, err := h.clientService.GetClient(params.ClientID); err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	if params.Scope == "" && len(h.config.DefaultScopes) > 0 {
		params.Scope = strings.Join(h.config.DefaultScopes, " ")
	}

	dc, err := h.deviceService.InitiateDeviceAuthorization(params)
	if err != nil {
		return nil, err
	}

	expiresIn := int64(time.Until(dc.ExpiresAt).Seconds())

	return &models.DeviceAuthorizationResponse{
		DeviceCode:              dc.DeviceCode,
		UserCode:                dc.UserCode,
		VerificationURI:         dc.VerificationURI,
		VerificationURIComplete: dc.VerificationURIComplete,
		ExpiresIn:               expiresIn,
		Interval:                dc.Interval,
	}, nil
}

// ValidateUserCode looks up a pending device authorization by user code.
// Call this before showing the user the approval screen so you can display
// what device/client is requesting access.
func (h *OauthHandler) ValidateUserCode(userCode string) (*models.DeviceCode, error) {
	return h.deviceService.ValidateUserCode(userCode)
}

// AuthorizeDeviceCode approves a device authorization request on behalf of a user.
// Call this after the user has authenticated and explicitly consented.
func (h *OauthHandler) AuthorizeDeviceCode(userCode string, userID string) error {
	return h.deviceService.AuthorizeDeviceCode(userCode, userID)
}

// DenyDeviceCode denies a device authorization request.
// Call this when the user explicitly rejects the device request.
func (h *OauthHandler) DenyDeviceCode(userCode string) error {
	return h.deviceService.DenyDeviceCode(userCode)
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

// UserInfoEndpoint returns OIDC standard user claims for the user identified by the access token.
// The access token is validated, then the user is loaded and claims are filtered to the
// scopes granted in that token (OIDC Core §5.3).
//
// Application code is responsible for:
//   - Extracting the Bearer token from the Authorization header
//   - Returning the result as JSON with Content-Type: application/json
func (h *OauthHandler) UserInfoEndpoint(accessToken string) (*models.UserInfoResponse, error) {
	if !h.config.OIDCEnabled {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "OpenID Connect is not enabled",
		}
	}

	// Validate the access token
	token, err := h.accessTokenService.ValidateAccessToken(accessToken)
	if err != nil {
		return nil, utils.NewInvalidTokenError("invalid or expired access token")
	}

	// UserInfo requires the openid scope (OIDC Core §5.3)
	hasOpenID := false
	for _, sc := range token.Scope {
		if sc == models.ScopeOpenID {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidToken,
			Description: "access token does not have the openid scope",
		}
	}

	// Load the user
	u, err := h.userService.GetUser(token.UserID)
	if err != nil {
		return nil, utils.NewInvalidTokenError("user not found")
	}

	return h.userInfoService.GetUserInfo(u, token.Scope)
}

// PushedAuthorizationEndpoint handles Pushed Authorization Requests (RFC 9126).
// The client submits authorization parameters directly to the server and receives a
// short-lived request_uri that is then used at the authorization endpoint.
//
// The caller is responsible for authenticating the client before calling this method.
// The returned response should be sent as JSON with HTTP 201 Created.
func (h *OauthHandler) PushedAuthorizationEndpoint(clientID string, params *models.AuthorizationCodeRequestParams) (*models.PushedAuthorizationResponse, error) {
	if !h.config.AllowPAR {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "Pushed Authorization Requests are not enabled",
		}
	}

	if clientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}
	if params == nil {
		return nil, utils.NewInvalidRequestError("authorization parameters are required")
	}

	// Validate the client exists and redirect_uri is registered
	c, err := h.clientService.GetClient(clientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}
	if params.RedirectURI != "" && !h.clientService.ValidateRedirectURI(c, params.RedirectURI) {
		return nil, utils.NewInvalidRequestError("invalid redirect_uri")
	}

	return h.parService.PushAuthorizationRequest(clientID, params)
}

// ResolvePushedRequest retrieves and consumes a pushed authorization request_uri.
// Call this inside the authorization endpoint when a request_uri parameter is present.
// Returns the stored authorization parameters so they can be passed to AuthorizeEndpoint.
// The request_uri is marked as used and cannot be reused.
func (h *OauthHandler) ResolvePushedRequest(requestURI string, clientID string) (*models.AuthorizationCodeRequestParams, error) {
	return h.parService.ResolvePushedRequest(requestURI, clientID)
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
