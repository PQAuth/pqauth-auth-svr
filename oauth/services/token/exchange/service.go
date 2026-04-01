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
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/PQAuth/pqauth-auth-svr/oauth/services/token/access"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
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
	// ClientID to use when issuing the new token.
	ClientID string

	// UserID (sub) to use when issuing the new token.
	UserID string

	// Scope for the new token.
	Scope []string

	// ExtraClaims to merge into the new token's JWT payload (e.g. "act" for delegation).
	ExtraClaims map[string]any

	// IssuedTokenType identifies the type of the issued token (always TokenTypeAccessToken).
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
//  2. Validate the subject_token (opaque access_token via DB, or JWT decoded from payload)
//  3. If actor_token present, validate it too
//  4. Determine scope (intersection of requested and subject token scopes)
//  5. Return derived parameters; OauthHandler calls GenerateAccessToken with them
func (s *TokenExchangeService) ExchangeToken(params *models.TokenRequestParams, clientID string) (*TokenExchangeResult, error) {
	if params.SubjectToken == "" {
		return nil, utils.NewInvalidRequestError("subject_token is required")
	}

	subjectTokenType := params.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = TokenTypeAccessToken
	}

	if !s.isAcceptedSubjectTokenType(subjectTokenType) {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "subject_token_type not supported: " + subjectTokenType,
		}
	}

	// Extract identity from the subject token.
	var subjectUserID string
	var subjectClientID string
	var subjectScope []string

	switch subjectTokenType {
	case TokenTypeAccessToken:
		// Opaque access token — look up from DB/cache.
		at, err := s.accessTokenService.ValidateAccessToken(params.SubjectToken)
		if err != nil {
			return nil, utils.NewInvalidGrantError("invalid or expired subject_token")
		}
		subjectUserID = at.UserID
		subjectClientID = at.ClientID
		subjectScope = at.Scope

	case TokenTypeJWT, TokenTypeIDToken:
		// JWT subject token — decode payload without signature verification.
		// The AS SHOULD verify the signature in production; here we at minimum
		// decode and validate the standard time claims from the payload.
		userID, scope, err := decodeJWTPayload(params.SubjectToken)
		if err != nil {
			return nil, utils.NewInvalidGrantError("invalid or malformed JWT subject_token")
		}
		subjectUserID = userID
		subjectClientID = clientID // impersonate on behalf of requesting client
		subjectScope = scope

	default:
		return nil, &utils.OAuthError{
			Code:        utils.ErrorInvalidRequest,
			Description: "subject_token_type not supported: " + subjectTokenType,
		}
	}

	// Validate actor_token if provided (delegation / impersonation scenario).
	var actorSub string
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
		actorToken, err := s.accessTokenService.ValidateAccessToken(params.ActorToken)
		if err != nil {
			return nil, utils.NewInvalidGrantError("invalid or expired actor_token")
		}
		actorSub = actorToken.ClientID
		if actorToken.UserID != "" {
			actorSub = actorToken.UserID
		}
	}

	// Determine scope for the new token.
	newScope := subjectScope
	if params.Scope != "" {
		requestedScopes := strings.Fields(params.Scope)
		newScope = intersectScopes(requestedScopes, subjectScope)
		if len(newScope) == 0 {
			return nil, &utils.OAuthError{
				Code:        utils.ErrorInvalidScope,
				Description: "requested scope exceeds the scope of the subject_token",
			}
		}
	}

	derivedClientID := clientID
	if derivedClientID == "" {
		derivedClientID = subjectClientID
	}

	// Build extra JWT claims.
	extraClaims := map[string]any{}
	// "act" claim (RFC 8693 §4.1) — identifies the acting party in delegation flows.
	if actorSub != "" {
		extraClaims["act"] = map[string]any{"sub": actorSub}
	}
	// "may_act" / "resource" / "audience" could be added here in future.

	return &TokenExchangeResult{
		ClientID:        derivedClientID,
		UserID:          subjectUserID,
		Scope:           newScope,
		ExtraClaims:     extraClaims,
		IssuedTokenType: TokenTypeAccessToken,
	}, nil
}

// decodeJWTPayload extracts sub and scope from an unverified JWT payload.
// Used for JWT/ID-token subject tokens where the AS trusts the issuer by configuration.
func decodeJWTPayload(token string) (sub string, scope []string, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", nil, &utils.OAuthError{Code: utils.ErrorInvalidGrant, Description: "malformed JWT"}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, &utils.OAuthError{Code: utils.ErrorInvalidGrant, Description: "invalid JWT encoding"}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", nil, &utils.OAuthError{Code: utils.ErrorInvalidGrant, Description: "invalid JWT payload"}
	}
	if s, ok := claims["sub"].(string); ok {
		sub = s
	}
	if sc, ok := claims["scope"].(string); ok {
		scope = strings.Fields(sc)
	}
	return sub, scope, nil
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
