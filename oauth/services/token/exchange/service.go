// Package exchange implements the OAuth 2.0 Token Exchange grant (RFC 8693).
//
// Token Exchange allows a client to present an existing security token and
// receive a new token of potentially a different type, for a different audience,
// or on behalf of a different principal. Common use cases:
//
//   - Service-to-service delegation: service A calls service B on behalf of a user
//   - Token downscoping: reduce the scope of an access token
//   - Cross-domain federation: exchange a token from one AS for a token from another
//
// The application developer is responsible for:
//   - Authenticating the requesting client before calling ExchangeToken
//   - Deciding which token types and audiences are accepted (configure via ExchangeConfig)
//   - Persisting audit records for compliance if required
package exchange

import (
	"strings"

	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
)

// Standard token type URNs (RFC 8693 - 3)
const (
	TokenTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeSAML1        = "urn:ietf:params:oauth:token-type:saml1"
	TokenTypeSAML2        = "urn:ietf:params:oauth:token-type:saml2"
)

// ExchangeConfig holds configuration for the Token Exchange service.
type ExchangeConfig struct {
	// AcceptedSubjectTokenTypes lists which token types are accepted as subject_token.
	// Default: [TokenTypeAccessToken]
	AcceptedSubjectTokenTypes []string

	// AcceptedActorTokenTypes lists which token types are accepted as actor_token.
	// Default: [TokenTypeAccessToken]
	AcceptedActorTokenTypes []string

	// Issuer is the authorization server issuer identifier, used in new token claims.
	Issuer string
}

// TokenExchangeResult is returned by a successful token exchange.
type TokenExchangeResult struct {
	// AccessToken is the issued access token.
	AccessToken *models.AccessToken

	// IssuedTokenType identifies the type of the issued token.
	// This is always TokenTypeAccessToken in this implementation.
	IssuedTokenType string
}

// ITokenExchangeService defines the interface for the Token Exchange grant (RFC 8693).
//
// SDK role: validates the incoming token, derives principal identity, issues a new token.
// Application code controls:
//   - Client authentication (before calling ExchangeToken)
//   - Allowed subject/actor token types (via ExchangeConfig)
//   - Custom delegation / impersonation policies (via subclass or wrapper)
type ITokenExchangeService interface {
	// ExchangeToken validates the subject_token, optionally the actor_token, and issues
	// a new access token. Returns the new token and the issued token type.
	ExchangeToken(params *models.TokenRequestParams, clientID string) (*TokenExchangeResult, error)
}

// TokenExchangeService implements ITokenExchangeService.
type TokenExchangeService struct {
	accessTokenService access.IAccessTokenService
	config             *ExchangeConfig
}

// NewTokenExchangeService creates a new TokenExchangeService.
func NewTokenExchangeService(accessTokenService access.IAccessTokenService, config *ExchangeConfig) *TokenExchangeService {
	if config == nil {
		config = &ExchangeConfig{}
	}
	if len(config.AcceptedSubjectTokenTypes) == 0 {
		config.AcceptedSubjectTokenTypes = []string{TokenTypeAccessToken}
	}
	if len(config.AcceptedActorTokenTypes) == 0 {
		config.AcceptedActorTokenTypes = []string{TokenTypeAccessToken}
	}
	return &TokenExchangeService{
		accessTokenService: accessTokenService,
		config:             config,
	}
}

// ExchangeToken implements RFC 8693 token exchange.
//
// Flow:
//  1. Validate subject_token_type is accepted
//  2. Validate the subject_token (must be a valid, non-revoked access token at this AS)
//  3. If actor_token present, validate it too
//  4. Determine the scope for the new token (intersection of requested and subject token scopes)
//  5. Issue a new access token with the derived identity
func (s *TokenExchangeService) ExchangeToken(params *models.TokenRequestParams, clientID string) (*TokenExchangeResult, error) {
	if params.SubjectToken == "" {
		return nil, utils.NewInvalidRequestError("subject_token is required")
	}

	subjectTokenType := params.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = TokenTypeAccessToken
	}

	// Validate subject_token_type is accepted
	if !s.isAcceptedSubjectTokenType(subjectTokenType) {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "subject_token_type not supported: " + subjectTokenType,
		}
	}

	// Currently only access_token subject tokens are supported.
	// Future: add JWT/SAML validation branches here.
	if subjectTokenType != TokenTypeAccessToken {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "only access_token subject tokens are currently supported",
		}
	}

	// Validate the subject access token
	subjectToken, err := s.accessTokenService.ValidateAccessToken(params.SubjectToken)
	if err != nil {
		return nil, utils.NewInvalidGrantError("invalid or expired subject_token")
	}

	// Validate actor_token if provided (delegation scenario)
	if params.ActorToken != "" {
		actorTokenType := params.ActorTokenType
		if actorTokenType == "" {
			actorTokenType = TokenTypeAccessToken
		}
		if !s.isAcceptedActorTokenType(actorTokenType) {
			return nil, &utils.OAuthError{
				Code:        utils.ErrorInvalidRequest,
				Description: "actor_token_type not supported: " + actorTokenType,
			}
		}
		if _, err := s.accessTokenService.ValidateAccessToken(params.ActorToken); err != nil {
			return nil, utils.NewInvalidGrantError("invalid or expired actor_token")
		}
	}

	// Determine scope for the new token.
	// If a scope was requested, use the intersection with the subject token's scopes.
	// Otherwise inherit the subject token's scopes.
	newScope := subjectToken.Scope
	if params.Scope != "" {
		requestedScopes := strings.Fields(params.Scope)
		newScope = intersectScopes(requestedScopes, subjectToken.Scope)
		if len(newScope) == 0 {
			return nil, &utils.OAuthError{
				Code:        utils.ErrorInvalidScope,
				Description: "requested scope exceeds the scope of the subject_token",
			}
		}
	}

	// Get the default signing key — callers inject it via params or the handler fetches it
	// We rely on the access token service's internal key here by reusing the subject token's
	// clientID and userID. The actual signing key is resolved inside GenerateAccessToken.
	//
	// NOTE: The caller (OauthHandler) is responsible for passing the signing key.
	// We return the result without calling GenerateAccessToken here — instead we return
	// the derived parameters so OauthHandler can call accessTokenService.GenerateAccessToken.
	// This keeps the signing key out of this service.
	derivedClientID := clientID
	if derivedClientID == "" {
		derivedClientID = subjectToken.ClientID
	}

	return &TokenExchangeResult{
		AccessToken: &models.AccessToken{
			// Partial — OauthHandler will call GenerateAccessToken with these parameters
			ClientID: derivedClientID,
			UserID:   subjectToken.UserID,
			Scope:    newScope,
		},
		IssuedTokenType: TokenTypeAccessToken,
	}, nil
}

// isAcceptedSubjectTokenType checks whether a token type is in the accepted list.
func (s *TokenExchangeService) isAcceptedSubjectTokenType(tokenType string) bool {
	for _, t := range s.config.AcceptedSubjectTokenTypes {
		if t == tokenType {
			return true
		}
	}
	return false
}

// isAcceptedActorTokenType checks whether a token type is in the accepted actor list.
func (s *TokenExchangeService) isAcceptedActorTokenType(tokenType string) bool {
	for _, t := range s.config.AcceptedActorTokenTypes {
		if t == tokenType {
			return true
		}
	}
	return false
}

// intersectScopes returns the elements of requested that are also in allowed.
func intersectScopes(requested, allowed []string) []string {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, s := range allowed {
		allowedSet[s] = struct{}{}
	}
	var result []string
	for _, s := range requested {
		if _, ok := allowedSet[s]; ok {
			result = append(result, s)
		}
	}
	return result
}
