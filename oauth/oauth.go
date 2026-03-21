package oauth

import (
	"context"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-auth-svr/oauth/config"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/authorization"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/client"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/device"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/oidc"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
	client_credentials "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/client_credentials"
	token_exchange "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/exchange"
	jwt_bearer "github.com/PQAuth/pqauth-auth-svr/oauth/services/token/jwt_bearer"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/refresh"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/user"
	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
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
	jwt  jwt.JWTHelper
	jwks jwt.JWKSManager
	// OAuth services
	clientService            client.IClientService
	userService              user.IUserService
	pkceService              authorization.IPKCEService
	accessTokenService       access.IAccessTokenService
	refreshTokenService      refresh.IRefreshTokenService
	clientAssertionService   authorization.IClientAssertionVerificationService
	clientCredentialsService client_credentials.IClientCredentialsService
	deviceService            device.IDeviceService
	jwtBearerService         jwt_bearer.IJWTBearerService
	parService               authorization.IPARService
	scopeService             authorization.IScopeService
	userInfoService          user.IUserInfoService
	tokenExchangeService     token_exchange.ITokenExchangeService
	oidcService              oidc.IOIDCService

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
	userService := user.NewUserService(database)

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
		RotateOnUse:       cfg.RotateRefreshToken,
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
		// JTI validator: check uniqueness via cache to prevent assertion replay (RFC 7523 §2.1).
		// The JTI is stored for MaxAssertionAge so replays within that window are rejected.
		JTIValidator: buildJTIValidator(cache, 5*time.Minute),
	}
	clientAssertionService, err := authorization.NewClientAssertionVerificationService(jwtHelper, clientAssertionVerificationConfig)
	if err != nil {
		return nil, err
	}

	// Client Credentials Grant (RFC 6749 - 4.4)
	clientCredentialsService := client_credentials.NewClientCredentialsService(accessTokenService)

	// Device Authorization Grant (RFC 8628)
	deviceConfig := &device.DeviceConfig{
		CodeDuration:    cfg.DeviceCodeDuration,
		PollingInterval: cfg.DeviceCodeInterval,
		UserCodeLength:  cfg.DeviceUserCodeLength,
		VerificationURI: cfg.VerificationURI,
	}
	deviceService := device.NewDeviceService(database, cache, cryptoHelper, deviceConfig)

	// JWT Bearer Grant (RFC 7523 - 2.1)
	jwtBearerAudience := cfg.JWTBearerAudience
	if len(jwtBearerAudience) == 0 {
		jwtBearerAudience = []string{cfg.Issuer}
	}
	jwtBearerConfig := &jwt_bearer.JWTBearerConfig{
		Audience:          jwtBearerAudience,
		AllowedAlgorithms: cfg.AllowedAlgorithms,
	}
	jwtBearerService := jwt_bearer.NewJWTBearerService(jwtHelper, jwksManager, jwtBearerConfig)

	// Scope validation service (RFC 6749 - 3.3)
	scopeService := authorization.NewScopeService()

	// UserInfo service (OIDC Core - 5.3)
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

	// OIDC ID Token service (OIDC Core 1.0 - 2, - 3.1.3.3)
	oidcService := oidc.NewOIDCService(jwtHelper, hasher)

	return &OauthHandler{
		config:                   cfg,
		db:                       database,
		cache:                    cache,
		jwt:                      jwtHelper,
		jwks:                     jwksManager,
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
		oidcService:              oidcService,
		hasher:                   hasher,
		crypto:                   cryptoHelper,
	}, nil
}

// AuthorizeEndpoint handles the authorization request (Step 1 of OAuth flow).
// This creates an authorization code that can be exchanged for tokens.
func (h *OauthHandler) AuthorizeEndpoint(params *models.AuthorizationCodeRequestParams, userID string) (*models.AuthorizationCodeRequest, error) {
	// PAR enforcement (RFC 9126 - 4): when RequirePAR is set, reject any request
	// that does not carry a request_uri — inline parameters are not permitted.
	if h.config.RequirePAR && params.RequestURI == "" {
		return nil, utils.NewInvalidRequestError("pushed authorization request (request_uri) is required")
	}

	// PAR resolution: when a request_uri is present, replace the incoming params
	// with the pre-registered parameters stored by the PAR endpoint (RFC 9126 - 4).
	// The resolved object already contains client_id and all auth parameters.
	if params.RequestURI != "" {
		if params.ClientID == "" {
			return nil, utils.NewInvalidRequestError("client_id is required with request_uri")
		}
		resolved, err := h.parService.ResolvePushedRequest(params.RequestURI, params.ClientID)
		if err != nil {
			return nil, err
		}
		params = resolved
	}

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

	// Apply default scopes when none were requested
	if params.Scope == "" && len(h.config.DefaultScopes) > 0 {
		params.Scope = strings.Join(h.config.DefaultScopes, " ")
	}

	// Validate requested scopes against those registered for this client (RFC 6749 - 3.3).
	if params.Scope != "" {
		allowedScopes, err := h.scopeService.ValidateRequestedScopes(client, strings.Fields(params.Scope))
		if err != nil {
			return nil, err
		}
		params.Scope = strings.Join(allowedScopes, " ")
	}

	// Generate authorization code with PKCE
	authCode, err := h.pkceService.GenerateAuthorizationCode(params, userID)
	if err != nil {
		return nil, err
	}

	// Algorithm negotiation: determine which signing algorithm to use when the token
	// endpoint later redeems this auth code.  We do this here (at authorize time) so
	// the negotiated result travels with the auth code and survives to the token step.
	//
	// Priority:
	//  1. supported_algs from the current request params
	//  2. Client's registered TokenSigningAlg
	//  3. Server AlgorithmPreferenceOrder default
	if len(params.SupportedAlgs) > 0 {
		signingKey, algErr := h.resolveSigningKey(params.SupportedAlgs, params.ClientID)
		if algErr != nil {
			return nil, algErr
		}
		authCode.NegotiatedAlg = signingKey.Algorithm
		// Persist NegotiatedAlg so the token endpoint honours the same algorithm.
		// Failure here means the token endpoint would re-negotiate and may select
		// a different algorithm than the client declared support for.
		if err := h.db.UpdateAuthorizationCode(authCode); err != nil {
			return nil, utils.NewServerError("failed to persist negotiated algorithm")
		}
	}

	return authCode, nil
}

// TokenEndpoint handles all token requests (Step 2 of OAuth flows).
// Supported grant types:
//   - authorization_code                                  (RFC 6749 - 4.1)
//   - refresh_token                                       (RFC 6749 - 6)
//   - client_credentials                                  (RFC 6749 - 4.4)
//   - urn:ietf:params:oauth:grant-type:device_code        (RFC 8628)
//   - urn:ietf:params:oauth:grant-type:jwt-bearer         (RFC 7523 - 2.1)
//   - urn:ietf:params:oauth:grant-type:token-exchange     (RFC 8693)
func (h *OauthHandler) TokenEndpoint(params *models.TokenRequestParams) (map[string]any, error) {
	// Validate that the client is permitted to use the requested grant type.
	// jwt-bearer is skipped here because the client is identified from the assertion
	// iss claim (params.ClientID may be empty); grant type is checked inside the handler
	// after the client is resolved.
	if params.ClientID != "" &&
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
	client, err := h.clientService.ValidateClient(params.ClientID, params.ClientSecret)
	if err != nil {
		return nil, err
	}

	// Validate authorization code
	authCode, err := h.pkceService.ValidateAuthorizationCode(params.Code, params.ClientID, params.RedirectURI)
	if err != nil {
		return nil, err
	}

	// Mark authorization code as used BEFORE validating the code verifier.
	// Consuming the code immediately prevents retrying with the same auth code
	// after a PKCE failure (TOCTOU / code-reuse attack vector).
	if err := h.pkceService.MarkAuthorizationCodeAsUsed(authCode.AuthCode); err != nil {
		return nil, utils.NewInvalidGrantError("failed to mark authorization code as used")
	}

	// Validate PKCE code verifier (auth code is already consumed above)
	if err := h.pkceService.ValidateCodeVerifier(authCode, params.CodeVerifier); err != nil {
		return nil, err
	}

	// Parse scope
	scope := strings.Fields(authCode.Scope)

	// Resolve signing key via three-level negotiation.
	// NegotiatedAlg (if set on auth code) takes priority as level-1 preference.
	negotiationAlgs := params.SupportedAlgs
	if authCode.NegotiatedAlg != "" {
		// The authorize step already negotiated an algorithm — honour it.
		negotiationAlgs = []string{authCode.NegotiatedAlg}
	}
	signingKey, err := h.resolveSigningKey(negotiationAlgs, client.ID)
	if err != nil {
		return nil, err
	}

	// Generate access token
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		client.ID,
		authCode.UserID,
		scope,
		signingKey.Key,
		signingKey.KeyID,
		nil,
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
			h.linkTokenPair(accessToken, refreshToken)
			response["refresh_token"] = refreshToken.TokenId
		}
	}

	// Include OIDC ID Token when the openid scope was granted (OIDC Core - 3.1.3.3).
	if h.config.OIDCEnabled && containsScope(scope, models.ScopeOpenID) && authCode.UserID != "" {
		idToken, err := h.generateIDToken(client.ID, authCode.UserID, scope, authCode.Nonce, accessToken.Token, signingKey)
		if err != nil {
			return nil, err
		}
		if idToken != "" {
			response["id_token"] = idToken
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

	// Validate client (confidential clients must supply their secret)
	if _, err := h.clientService.ValidateClient(params.ClientID, params.ClientSecret); err != nil {
		return nil, err
	}

	// Validate client binding and rotate refresh token atomically.
	// The clientID is passed so RotateRefreshToken can reject the request BEFORE
	// revoking the old token if the client does not own it (prevents DoS where an
	// attacker with a stolen token revokes the legitimate owner's session).
	newRefreshToken, err := h.refreshTokenService.RotateRefreshToken(params.RefreshToken, params.ClientID)
	if err != nil {
		return nil, err
	}

	// Resolve signing key — refresh token carries the original client ID
	signingKey, err := h.resolveSigningKey(params.SupportedAlgs, newRefreshToken.ClientID)
	if err != nil {
		return nil, err
	}

	// Issue new access token using the refresh token's claims
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		newRefreshToken.ClientID,
		newRefreshToken.UserID,
		newRefreshToken.Scope,
		signingKey.Key,
		signingKey.KeyID,
		nil,
	)
	if err != nil {
		return nil, err
	}

	// Link the new access token to the new refresh token so cascade revocation works.
	h.linkTokenPair(accessToken, newRefreshToken)

	response := map[string]any{
		"access_token":  accessToken.Token,
		"token_type":    accessToken.TokenType,
		"expires_in":    accessToken.ExpiresIn,
		"scope":         strings.Join(accessToken.Scope, " "),
		"refresh_token": newRefreshToken.TokenId,
	}

	// Include OIDC ID Token when the openid scope was granted (OIDC Core - 12).
	if h.config.OIDCEnabled && containsScope(newRefreshToken.Scope, models.ScopeOpenID) && newRefreshToken.UserID != "" {
		idToken, err := h.generateIDToken(newRefreshToken.ClientID, newRefreshToken.UserID, newRefreshToken.Scope, "", accessToken.Token, signingKey)
		if err != nil {
			return nil, err
		}
		if idToken != "" {
			response["id_token"] = idToken
		}
	}

	return response, nil
}

// handleClientCredentialsGrant handles the Client Credentials Grant (RFC 6749 - 4.4).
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

	// Public clients are not permitted for client credentials (RFC 6749 - 4.4)
	if h.clientService.IsPublicClient(client) {
		return nil, utils.NewInvalidClientError("public clients cannot use the client_credentials grant")
	}

	scope := strings.Fields(params.Scope)
	if len(scope) == 0 && len(h.config.DefaultScopes) > 0 {
		scope = h.config.DefaultScopes
	}

	// Validate requested scopes against those registered for this client (RFC 6749 - 3.3).
	if len(scope) > 0 {
		scope, err = h.scopeService.ValidateRequestedScopes(client, scope)
		if err != nil {
			return nil, err
		}
	}

	signingKey, err := h.resolveSigningKey(params.SupportedAlgs, client.ID)
	if err != nil {
		return nil, err
	}

	accessToken, err := h.clientCredentialsService.GenerateToken(client.ID, scope, signingKey.Key, signingKey.KeyID)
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

// handleDeviceCodeGrant handles the Device Authorization Grant token exchange (RFC 8628 - 3.4).
// The device polls this endpoint until the user completes the authorization at VerificationURI.
func (h *OauthHandler) handleDeviceCodeGrant(params *models.TokenRequestParams) (map[string]any, error) {
	if params.DeviceCode == "" {
		return nil, utils.NewInvalidRequestError("device_code is required")
	}
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Validate client credentials. Public clients (no secret) pass an empty string;
	// ValidateClient handles that via the IsPublicClient / AllowPublicClients check.
	client, err := h.clientService.ValidateClient(params.ClientID, params.ClientSecret)
	if err != nil {
		return nil, err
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

	signingKey, err := h.resolveSigningKey(params.SupportedAlgs, client.ID)
	if err != nil {
		return nil, err
	}

	accessToken, err := h.accessTokenService.GenerateAccessToken(client.ID, dc.UserID, scope, signingKey.Key, signingKey.KeyID, nil)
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
			h.linkTokenPair(accessToken, refreshToken)
			response["refresh_token"] = refreshToken.TokenId
		}
	}

	// Include OIDC ID Token when the openid scope was granted (OIDC Core - 3.1.3.3).
	if h.config.OIDCEnabled && containsScope(scope, models.ScopeOpenID) && dc.UserID != "" {
		idToken, err := h.generateIDToken(client.ID, dc.UserID, scope, "", accessToken.Token, signingKey)
		if err != nil {
			return nil, err
		}
		if idToken != "" {
			response["id_token"] = idToken
		}
	}

	// Mark device code as consumed. This must succeed before returning the
	// token — an unused device code could be replayed to obtain another token
	// (RFC 8628 - 3.4 requires single-use).
	dc.Used = true
	if err := h.db.UpdateDeviceCode(dc); err != nil {
		return nil, utils.NewServerError("failed to mark device code as consumed")
	}

	return response, nil
}

// handleJWTBearerGrant handles the JWT Bearer Grant (RFC 7523 - 2.1).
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

	// Validate the client is permitted to use the jwt-bearer grant type.
	// Done here (not at TokenEndpoint) because params.ClientID may be empty and
	// the client identity comes from the assertion iss claim.
	if err := h.validateClientGrantType(client.ID, params.GrantType); err != nil {
		return nil, err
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

	signingKey, err := h.resolveSigningKey(params.SupportedAlgs, client.ID)
	if err != nil {
		return nil, err
	}

	accessToken, err := h.accessTokenService.GenerateAccessToken(client.ID, userID, scope, signingKey.Key, signingKey.KeyID, nil)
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

	signingKey, err := h.resolveSigningKey(params.SupportedAlgs, result.ClientID)
	if err != nil {
		return nil, err
	}

	// Issue the actual signed access token using the parameters derived by the exchange service.
	// ExtraClaims (e.g. "act" for delegation) are merged into the JWT payload.
	accessToken, err := h.accessTokenService.GenerateAccessToken(
		result.ClientID,
		result.UserID,
		result.Scope,
		signingKey.Key,
		signingKey.KeyID,
		result.ExtraClaims,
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

// DeviceAuthorizationEndpoint initiates a Device Authorization flow (RFC 8628 - 3.1).
// The client receives a device_code and user_code; the user visits VerificationURI
// to complete authorization while the device polls TokenEndpoint.
func (h *OauthHandler) DeviceAuthorizationEndpoint(params *models.DeviceAuthorizationRequest) (*models.DeviceAuthorizationResponse, error) {
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	// Validate client exists
	client, err := h.clientService.GetClient(params.ClientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	if params.Scope == "" && len(h.config.DefaultScopes) > 0 {
		params.Scope = strings.Join(h.config.DefaultScopes, " ")
	}

	// Validate requested scopes against those registered for this client (RFC 6749 - 3.3).
	if params.Scope != "" {
		allowedScopes, err := h.scopeService.ValidateRequestedScopes(client, strings.Fields(params.Scope))
		if err != nil {
			return nil, err
		}
		params.Scope = strings.Join(allowedScopes, " ")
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

// linkTokenPair records a bidirectional cross-reference between an access token
// and its paired refresh token so that revoking one can cascade to the other.
// It is called best-effort: if the DB updates fail the grant response is
// unaffected, but cascade revocation will not work for that pair.
func (h *OauthHandler) linkTokenPair(at *models.AccessToken, rt *models.RefreshToken) {
	if at == nil || rt == nil {
		return
	}
	at.RefreshFamilyID = rt.FamilyId // AT → RT family (for AT-revoke cascade)
	rt.AccessTokenRef = at.Token     // RT → AT JWT  (for RT-revoke cascade)
	_ = h.db.UpdateAccessToken(at)
	_ = h.db.UpdateRefreshToken(rt)
}

// RevokeToken revokes an access or refresh token (RFC 7009).
// clientID must be the ID of the authenticated client making the revocation request.
// Per RFC 7009 §2.1 the server MUST silently succeed (return nil) when the token
// was issued to a different client — revealing whether a token belongs to another
// client would be an information disclosure. The caller is responsible for
// authenticating the client before invoking this method.
//
// Cascade behaviour:
//   - Revoking an access token also revokes the entire refresh token family that
//     was paired with it, so the client cannot silently re-acquire tokens via
//     the refresh grant.
//   - Revoking a refresh token also revokes the paired access token (RFC 7009 §2
//     SHOULD) and the whole token family (all rotated siblings).
func (h *OauthHandler) RevokeToken(clientID, token, tokenTypeHint string) error {
	if clientID == "" {
		return utils.NewInvalidRequestError("client_id is required")
	}

	// Try to revoke as access token first.
	if tokenTypeHint == "" || tokenTypeHint == "access_token" {
		if at, err := h.accessTokenService.ValidateAccessToken(token); err == nil {
			// RFC 7009 §2.1: silently succeed when token belongs to another client.
			if at.ClientID != clientID {
				return nil
			}
			if err := h.accessTokenService.RevokeAccessToken(token); err == nil {
				// Cascade: revoke the linked refresh token family (best-effort).
				// Prevents the client from obtaining a new access token via the
				// refresh grant after explicitly revoking the current one.
				if at.RefreshFamilyID != "" {
					_ = h.refreshTokenService.RevokeTokenFamily(at.RefreshFamilyID)
				}
				return nil
			}
		}
	}

	// Try to revoke as refresh token.
	if tokenTypeHint == "" || tokenTypeHint == "refresh_token" {
		rt, err := h.refreshTokenService.ValidateRefreshToken(token)
		if err != nil {
			// RFC 7009 §2.2: unknown / expired tokens are not an error.
			return nil
		}
		// RFC 7009 §2.1: silently succeed when token belongs to another client.
		if rt.ClientID != clientID {
			return nil
		}
		if err := h.refreshTokenService.RevokeRefreshToken(token); err != nil {
			return err
		}
		// Cascade: revoke the linked access token (RFC 7009 §2 SHOULD, best-effort).
		if rt.AccessTokenRef != "" {
			_ = h.accessTokenService.RevokeAccessToken(rt.AccessTokenRef)
		}
		// Revoke the whole token family so all rotated siblings are also invalidated.
		if rt.FamilyId != "" {
			_ = h.refreshTokenService.RevokeTokenFamily(rt.FamilyId)
		}
		return nil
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
// scopes granted in that token (OIDC Core - 5.3).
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

	// UserInfo requires the openid scope (OIDC Core - 5.3)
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
		return nil, utils.NewInvalidClientError("client_assertion is invalid")
	}

	// All validations passed, return the authenticated client
	return client, nil
}

// JWKSEndpoint returns the public JSON Web Key Set for this authorization server.
//
// Resource servers and OIDC clients call this endpoint (typically published at
// /.well-known/jwks.json or the URL advertised in the discovery document) to obtain
// the public keys needed to verify access tokens and ID tokens.
//
// The returned bytes are JSON-encoded and ready to serve with
// Content-Type: application/json. Only the public components of each key are included.
func (h *OauthHandler) JWKSEndpoint() ([]byte, error) {
	return h.jwks.ToJSON()
}

// DiscoveryEndpoint builds the Authorization Server Metadata document (RFC 8414 +
// OIDC Discovery 1.0) for this server.
//
// The caller provides endpoint paths via endpoints. All paths should be absolute URLs
// (e.g. "https://auth.example.com/oauth2/authorize"). Leave a field empty to omit
// the corresponding entry from the document.
//
// The returned struct should be serialised as JSON and served at:
//   - /.well-known/openid-configuration  (OIDC Discovery 1.0)
//   - /.well-known/oauth-authorization-server  (RFC 8414)
//
// Both paths may return the same document when OIDC is enabled.
func (h *OauthHandler) DiscoveryEndpoint(endpoints *config.DiscoveryEndpoints) *models.OAuthServerMetadata {
	if endpoints == nil {
		endpoints = &config.DiscoveryEndpoints{}
	}

	// Collect the signing algorithms from configured keys in server preference order.
	// Using preference order (not map iteration) ensures the advertised list is ordered.
	preferredOrder := h.config.AlgorithmPreferenceOrder
	if len(preferredOrder) == 0 {
		preferredOrder = h.config.AllowedAlgorithms
	}
	algSet := make(map[string]struct{})
	for _, k := range h.config.SigningKeys {
		algSet[k.Algorithm] = struct{}{}
	}
	// Build signingAlgs respecting server preference order, only including algs with keys.
	var signingAlgs []string
	for _, alg := range preferredOrder {
		if _, hasKey := algSet[alg]; hasKey {
			signingAlgs = append(signingAlgs, alg)
		}
	}
	// Fallback: if no configured key matched, include all alg-set entries.
	if len(signingAlgs) == 0 {
		for alg := range algSet {
			signingAlgs = append(signingAlgs, alg)
		}
	}
	// For OIDC id_token_signing_alg_values_supported use same list.
	idTokenAlgs := signingAlgs
	if len(idTokenAlgs) == 0 {
		idTokenAlgs = h.config.AllowedAlgorithms
	}

	// Derive PQC subset.
	pqcAlgs := cryptography.FilterPQCAlgorithms(signingAlgs)

	// Build the list of enabled grant types.
	grantTypes := []string{
		"authorization_code",
		"refresh_token",
		"client_credentials",
	}
	if h.config.AllowJWTBearerGrant {
		grantTypes = append(grantTypes, "urn:ietf:params:oauth:grant-type:jwt-bearer")
	}
	if h.config.AllowTokenExchange {
		grantTypes = append(grantTypes, "urn:ietf:params:oauth:grant-type:token-exchange")
	}
	if h.config.VerificationURI != "" {
		grantTypes = append(grantTypes, "urn:ietf:params:oauth:grant-type:device_code")
	}

	meta := &models.OAuthServerMetadata{
		Issuer:                 h.config.Issuer,
		AuthorizationEndpoint:  endpoints.AuthorizationEndpoint,
		TokenEndpoint:          endpoints.TokenEndpoint,
		JwksURI:                endpoints.JwksEndpoint,
		IntrospectionEndpoint:  endpoints.IntrospectionEndpoint,
		RevocationEndpoint:     endpoints.RevocationEndpoint,
		RegistrationEndpoint:   endpoints.RegistrationEndpoint,
		ResponseTypesSupported: []string{"code"},
		GrantTypesSupported:    grantTypes,
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"private_key_jwt",
			"none",
		},
		TokenEndpointAuthSigningAlgValuesSupported: h.config.AllowedAlgorithms,
		CodeChallengeMethodsSupported:              h.config.AllowedCodeChallengeMethods,
		ScopesSupported:                            h.config.DefaultScopes,
		RequestURIParameterSupported:               h.config.AllowPAR,

		// PQAuth algorithm negotiation extensions
		SigningAlgValuesSupported: signingAlgs,
		PQCAlgorithmsSupported:    pqcAlgs,
		PQCRequired:               h.config.PQCRequired,
	}

	// PAR (RFC 9126)
	if h.config.AllowPAR && endpoints.PushedAuthorizationEndpoint != "" {
		meta.PushedAuthorizationRequestEndpoint = endpoints.PushedAuthorizationEndpoint
		meta.RequirePushedAuthorizationRequests = h.config.RequirePAR
	}

	// Device Authorization (RFC 8628)
	if endpoints.DeviceAuthorizationEndpoint != "" {
		meta.DeviceAuthorizationEndpoint = endpoints.DeviceAuthorizationEndpoint
	}

	// OIDC-specific fields
	if h.config.OIDCEnabled {
		meta.UserinfoEndpoint = endpoints.UserinfoEndpoint
		meta.IDTokenSigningAlgValuesSupported = idTokenAlgs
		meta.SubjectTypesSupported = []string{"public"}
		meta.ClaimsSupported = []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
			"name", "given_name", "family_name", "middle_name", "nickname",
			"preferred_username", "profile", "picture", "website",
			"email", "email_verified",
			"phone_number", "phone_number_verified",
			"address",
			"gender", "birthdate", "zoneinfo", "locale", "updated_at",
		}
	}

	return meta
}

// generateIDToken is an internal helper that builds and signs an OIDC ID Token.
// Returns an empty string with no error only when OIDC is disabled or signingKey
// is nil (legitimate "no ID token" cases). Returns an error if signing fails so
// callers can fail the token response rather than silently omitting the id_token.
func (h *OauthHandler) generateIDToken(clientID, userID string, scope []string, nonce, accessToken string, signingKey *config.JWTKeyConfig) (string, error) {
	if !h.config.OIDCEnabled || signingKey == nil {
		return "", nil
	}

	dur := h.config.OIDCIDTokenDuration
	if dur <= 0 {
		dur = h.config.AccessTokenDuration
	}

	params := &oidc.IDTokenParams{
		Issuer:      h.config.Issuer,
		ClientID:    clientID,
		UserID:      userID,
		Nonce:       nonce,
		Duration:    dur,
		Scopes:      scope,
		AccessToken: accessToken,
	}

	// Load user profile claims when scope includes profile/email/phone/address.
	if containsAnyScope(scope, models.ScopeProfile, models.ScopeEmail, models.ScopePhone, models.ScopeAddress) {
		if u, err := h.userService.GetUser(userID); err == nil {
			params.User = u
		}
	}

	idToken, err := h.oidcService.GenerateIDToken(params, signingKey.Key)
	if err != nil {
		return "", utils.NewServerError("failed to generate ID token")
	}
	return idToken, nil
}

// resolveSigningKey selects the signing key for an outgoing token using the
// three-level algorithm negotiation hierarchy:
//
//  1. supportedAlgs — algorithms the client declared it supports in this request
//     (from supported_algs query/form parameter or stored NegotiatedAlg on auth code)
//  2. clientID — per-client registered preference (Client.TokenSigningAlg in the DB)
//  3. server AlgorithmPreferenceOrder / default — global server fallback
//
// Returns an error when StrictAlgNegotiation is set and supported_algs has no
// intersection with the server's preference order, when PQCRequired is set and
// the negotiated algorithm is classical, or when no signing key is configured.
func (h *OauthHandler) resolveSigningKey(supportedAlgs []string, clientID string) (*config.JWTKeyConfig, error) {
	// Look up the client's registered algorithm preference (level 2).
	// A missing client is not fatal here — the caller already validated the client.
	clientRegisteredAlg := ""
	if clientID != "" {
		if c, err := h.clientService.GetClient(clientID); err == nil && c != nil {
			clientRegisteredAlg = c.TokenSigningAlg
		}
	}

	key := h.config.NegotiateSigningKey(supportedAlgs, clientRegisteredAlg)
	if key == nil {
		if h.config.StrictAlgNegotiation && len(supportedAlgs) > 0 {
			return nil, &utils.OAuthError{
				Code:        utils.ErrorInvalidRequest,
				Description: "token signing algorithm negotiation failed: none of [" + strings.Join(supportedAlgs, ", ") + "] are supported by this server",
			}
		}
		if h.config.PQCRequired && len(supportedAlgs) > 0 {
			return nil, &utils.OAuthError{
				Code:        utils.ErrorInvalidRequest,
				Description: "token signing algorithm negotiation failed: no post-quantum algorithm in common",
			}
		}
		if len(h.config.SigningKeys) == 0 {
			return nil, utils.NewInvalidRequestError("no signing key configured")
		}
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "token signing algorithm negotiation failed: no common algorithm found",
		}
	}
	return key, nil
}

// buildJTIValidator returns a JTI uniqueness checker backed by the cache.
// On first use, the JTI is stored with the given TTL and true is returned.
// On subsequent calls with the same JTI, false is returned (replay detected).
// If the cache is nil, uniqueness is not enforced (presence-only check remains).
func buildJTIValidator(cache interfaces.ICacheDB, ttl time.Duration) func(string) (bool, error) {
	if cache == nil {
		return nil
	}
	return func(jti string) (bool, error) {
		ctx := context.Background()
		key := "assertion_jti:" + jti
		if existing, err := cache.GetString(ctx, key); err == nil && existing != "" {
			return false, nil // JTI already seen — replay attack
		}
		if err := cache.SetString(ctx, key, "1", &interfaces.CacheOptions{
			TTL: int(ttl.Seconds()),
		}); err != nil {
			return false, err
		}
		return true, nil
	}
}

// containsScope reports whether scope is present in scopes.
func containsScope(scopes []string, scope string) bool {
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// containsAnyScope reports whether any of the target scopes appear in scopes.
func containsAnyScope(scopes []string, targets ...string) bool {
	for _, t := range targets {
		if containsScope(scopes, t) {
			return true
		}
	}
	return false
}
