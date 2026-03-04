// Package oidc implements OpenID Connect ID Token generation (OIDC Core 1.0 - 2, - 3.1.3.3).
//
// The IOIDCService interface provides:
//   - GenerateIDToken: builds and signs an OIDC ID Token JWT
//   - ComputeAtHash: computes the at_hash claim for binding the ID token to an access token
//
// User claims are populated from User.Extra using standard OIDC claim name conventions,
// filtered to the scopes granted in the access token (profile, email, phone, address).
// If your application stores claims under different keys, provide a custom IOIDCService.
package oidc

import (
	"encoding/base64"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// IOIDCService defines the interface for OpenID Connect ID Token operations.
type IOIDCService interface {
	// GenerateIDToken creates and signs an OIDC ID Token (OIDC Core - 2).
	//
	// The token always includes: iss, sub, aud, exp, iat.
	// Optional claims added when non-zero: auth_time, nonce, acr, amr, at_hash.
	// User profile/email/phone/address claims are included based on granted scopes.
	GenerateIDToken(params *IDTokenParams, signingKey *jwt.SigningKey) (string, error)

	// ComputeAtHash computes the at_hash claim (OIDC Core - 3.1.3.6).
	//
	// Algorithm: hash the access token with the algorithm family of the ID token's
	// signing algorithm (RS256/ES256/PS256 → SHA-256, RS384 → SHA-384, RS512 → SHA-512,
	// all others → SHA-256), then take the left half and base64url-encode (no padding).
	ComputeAtHash(accessToken string, jwtAlgorithm string) (string, error)
}

// IDTokenParams holds all inputs needed to generate an OIDC ID Token.
type IDTokenParams struct {
	// Issuer is the iss claim — typically the authorization server's URL (REQUIRED).
	Issuer string

	// ClientID is the aud claim — the OAuth client receiving the ID token (REQUIRED).
	ClientID string

	// UserID is the sub claim — the end-user's unique identifier (REQUIRED).
	UserID string

	// Nonce is echoed back from the original authorization request (OIDC Core - 3.1.2.1).
	// Included in the token when non-empty. Clients MUST verify this matches their request.
	Nonce string

	// AuthTime is the Unix timestamp of when the end-user last authenticated.
	// Included in the token when > 0. Required when max_age was requested.
	AuthTime int64

	// Duration controls how long the ID token is valid. Defaults to 1 hour when 0.
	Duration time.Duration

	// ACR is the Authentication Context Class Reference (optional).
	ACR string

	// AMR is the Authentication Methods References list (optional).
	AMR []string

	// Scopes are the granted scopes — used to determine which user claims to include.
	Scopes []string

	// User provides the source for OIDC user profile claims.
	// Claims are read from User.ID, User.Username, User.Email, and User.Extra.
	// May be nil if only standard claims are needed.
	User *models.User

	// AccessToken, when non-empty, triggers at_hash computation (OIDC Core - 3.1.3.6).
	// at_hash binds the ID token to the accompanying access token.
	AccessToken string
}

// OIDCService is the default IOIDCService implementation.
type OIDCService struct {
	jwtHelper jwt.JWTHelper
	hasher    cryptography.Hasher
}

// NewOIDCService creates a new OIDCService.
func NewOIDCService(jwtHelper jwt.JWTHelper, hasher cryptography.Hasher) *OIDCService {
	return &OIDCService{jwtHelper: jwtHelper, hasher: hasher}
}

// GenerateIDToken creates and signs an OIDC ID Token JWT.
func (s *OIDCService) GenerateIDToken(params *IDTokenParams, signingKey *jwt.SigningKey) (string, error) {
	if params.Issuer == "" {
		return "", &utils.OAuthError{Code: utils.ErrorServerError, Description: "issuer is required for ID token"}
	}
	if params.ClientID == "" {
		return "", &utils.OAuthError{Code: utils.ErrorServerError, Description: "client_id is required for ID token"}
	}
	if params.UserID == "" {
		return "", &utils.OAuthError{Code: utils.ErrorServerError, Description: "user_id is required for ID token"}
	}

	dur := params.Duration
	if dur <= 0 {
		dur = time.Hour
	}

	// Build the private claims map. Standard claims (iss, sub, aud, exp, iat) are set
	// via JWTOptions so the JWT library handles encoding and time arithmetic.
	claims := map[string]any{}

	// auth_time: time of user's last authentication (required when max_age was requested;
	// always included here when available — OIDC Core - 2).
	if params.AuthTime > 0 {
		claims["auth_time"] = params.AuthTime
	}

	// nonce: MUST be echoed back when it was present in the authorization request.
	if params.Nonce != "" {
		claims["nonce"] = params.Nonce
	}

	// acr / amr: authentication context claims (optional).
	if params.ACR != "" {
		claims["acr"] = params.ACR
	}
	if len(params.AMR) > 0 {
		claims["amr"] = params.AMR
	}

	// at_hash: binds the ID token to the access token (OIDC Core - 3.1.3.6).
	if params.AccessToken != "" {
		atHash, err := s.ComputeAtHash(params.AccessToken, signingKey.Algorithm)
		if err == nil {
			claims["at_hash"] = atHash
		}
		// Non-fatal: at_hash is RECOMMENDED, not REQUIRED when returning both tokens.
	}

	// Populate scope-dependent user claims (profile, email, phone, address).
	if params.User != nil {
		addUserClaims(claims, params.User, params.Scopes)
	}

	opts := &jwt.JWTOptions{
		Issuer:    params.Issuer,
		Subject:   params.UserID,
		Audience:  []string{params.ClientID},
		ExpiresIn: dur,
	}

	return s.jwtHelper.Sign(claims, signingKey, opts)
}

// ComputeAtHash computes the at_hash claim for the given access token and JWT algorithm.
//
// Per OIDC Core - 3.1.3.6:
//  1. Hash the access token octets with the hash algorithm that corresponds to
//     the ID token's signing algorithm (e.g. RS256 → SHA-256).
//  2. Take the left-most half of the hash bytes.
//  3. Base64url-encode the result (no padding).
func (s *OIDCService) ComputeAtHash(accessToken string, jwtAlgorithm string) (string, error) {
	hashAlg := hashAlgorithmForJWT(jwtAlgorithm)
	hash, err := s.hasher.HashBytesRaw([]byte(accessToken), hashAlg)
	if err != nil {
		return "", err
	}
	// Take the left half of the hash bytes.
	half := hash[:len(hash)/2]
	return base64.RawURLEncoding.EncodeToString(half), nil
}

// hashAlgorithmForJWT maps a JWT signing algorithm to the corresponding hash function
// used for at_hash computation (OIDC Core - 3.1.3.6).
func hashAlgorithmForJWT(jwtAlg string) string {
	switch strings.ToUpper(jwtAlg) {
	case "RS256", "ES256", "PS256", "HS256":
		return cryptography.SHA256
	case "RS384", "ES384", "PS384", "HS384":
		return cryptography.SHA384
	case "RS512", "ES512", "PS512", "HS512":
		return cryptography.SHA512
	default:
		// EdDSA, ML-DSA-44/65/87, SPHINCS+, Falcon → SHA-256 by convention.
		// "use a hash algorithm with security strength >= the JWS algorithm" (OIDC Core - 3.1.3.6).
		return cryptography.SHA256
	}
}

// addUserClaims populates scope-dependent OIDC user claims into the claims map.
// Only claims corresponding to granted scopes are included (OIDC Core - 5.4).
func addUserClaims(claims map[string]any, user *models.User, scopes []string) {
	scopeSet := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		scopeSet[sc] = true
	}

	extra := user.Extra
	if extra == nil {
		extra = map[string]any{}
	}

	// profile scope (OIDC Core - 5.1)
	if scopeSet[models.ScopeProfile] {
		maybeSet(claims, "name", extra["name"])
		maybeSet(claims, "given_name", extra["given_name"])
		maybeSet(claims, "family_name", extra["family_name"])
		maybeSet(claims, "middle_name", extra["middle_name"])
		maybeSet(claims, "nickname", extra["nickname"])
		// preferred_username: fall back to User.Username if not in Extra
		if v, ok := extra["preferred_username"]; ok {
			claims["preferred_username"] = v
		} else if user.Username != "" {
			claims["preferred_username"] = user.Username
		}
		maybeSet(claims, "profile", extra["profile"])
		maybeSet(claims, "picture", extra["picture"])
		maybeSet(claims, "website", extra["website"])
		maybeSet(claims, "gender", extra["gender"])
		maybeSet(claims, "birthdate", extra["birthdate"])
		maybeSet(claims, "zoneinfo", extra["zoneinfo"])
		maybeSet(claims, "locale", extra["locale"])
		maybeSet(claims, "updated_at", extra["updated_at"])
	}

	// email scope (OIDC Core - 5.1)
	if scopeSet[models.ScopeEmail] {
		// Prefer User.Email (the canonical field) over Extra["email"]
		if user.Email != "" {
			claims["email"] = user.Email
		} else {
			maybeSet(claims, "email", extra["email"])
		}
		maybeSet(claims, "email_verified", extra["email_verified"])
	}

	// phone scope (OIDC Core - 5.1)
	if scopeSet[models.ScopePhone] {
		maybeSet(claims, "phone_number", extra["phone_number"])
		maybeSet(claims, "phone_number_verified", extra["phone_number_verified"])
	}

	// address scope (OIDC Core - 5.1)
	if scopeSet[models.ScopeAddress] {
		maybeSet(claims, "address", extra["address"])
	}
}

// maybeSet adds key→value to dst only when value is non-nil.
func maybeSet(dst map[string]any, key string, value any) {
	if value != nil {
		dst[key] = value
	}
}
