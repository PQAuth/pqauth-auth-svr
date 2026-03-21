package authorization

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// IPKCEService defines the interface for PKCE operations
type IPKCEService interface {
	// GenerateAuthorizationCode creates a new authorization code with PKCE parameters
	GenerateAuthorizationCode(params *models.AuthorizationCodeRequestParams, userID string) (*models.AuthorizationCodeRequest, error)

	// ValidateAuthorizationCode validates an authorization code
	ValidateAuthorizationCode(code, clientID, redirectURI string) (*models.AuthorizationCodeRequest, error)

	// ValidateCodeVerifier validates the code verifier against the code challenge
	ValidateCodeVerifier(authRequest *models.AuthorizationCodeRequest, codeVerifier string) error

	// MarkAuthorizationCodeAsUsed marks an authorization code as used
	MarkAuthorizationCodeAsUsed(authCode string) error
}

// PKCEService implements the PKCE service for OAuth 2.0
type PKCEService struct {
	db     interfaces.IPersistentDB
	cache  interfaces.ICacheDB
	hasher cryptography.Hasher
	crypto cryptography.CryptoHelper
	config *PKCEConfig
}

// PKCEConfig holds PKCE-specific configuration
type PKCEConfig struct {
	AuthCodeDuration time.Duration
	AuthCodeLength   int
	RequirePKCE      bool
	AllowedMethods   []string
	// HashAlgorithm specifies the default hashing algorithm for S256 method
	// Supported: SHA224, SHA256, SHA384, SHA512, SHA3-224, SHA3-256, SHA3-384, SHA3-512
	// Default: SHA256
	HashAlgorithm string
}

// NewPKCEService creates a new PKCE service
func NewPKCEService(
	database interfaces.IPersistentDB,
	cache interfaces.ICacheDB,
	hasher cryptography.Hasher,
	crypto cryptography.CryptoHelper,
	config *PKCEConfig,
) *PKCEService {
	if config == nil {
		config = &PKCEConfig{
			AuthCodeDuration: 10 * time.Minute,
			AuthCodeLength:   32,
			RequirePKCE:      true,
			// RFC 7636 defines "plain" and "S256". Only S256 (and stronger variants)
		// are enabled by default; PLAIN is not included because it provides no
		// protection against interception of the code_challenge.
		// MD5 and SHA1 are excluded as they are cryptographically broken.
		AllowedMethods: []string{
			"S256", "SHA256",
			"S224", "SHA224",
			"S384", "SHA384",
			"S512", "SHA512",
			"S3-224", "SHA3-224",
			"S3-256", "SHA3-256",
			"S3-384", "SHA3-384",
			"S3-512", "SHA3-512",
			"SHAKE128",
			"SHAKE256",
		},
			HashAlgorithm: cryptography.SHA256,
		}
	}

	// Set default hash algorithm if not specified
	if config.HashAlgorithm == "" {
		config.HashAlgorithm = cryptography.SHA256
	}

	// Normalize AllowedMethods to uppercase so validatePKCEParams (which uses
	// strings.ToUpper on the incoming method) always compares uppercase-to-uppercase,
	// regardless of the case supplied by the caller (e.g. "plain" → "PLAIN").
	for i, method := range config.AllowedMethods {
		config.AllowedMethods[i] = strings.ToUpper(method)
	}

	return &PKCEService{
		db:     database,
		cache:  cache,
		hasher: hasher,
		crypto: crypto,
		config: config,
	}
}

// GenerateAuthorizationCode creates a new authorization code with PKCE parameters
func (s *PKCEService) GenerateAuthorizationCode(params *models.AuthorizationCodeRequestParams, userID string) (*models.AuthorizationCodeRequest, error) {
	// Validate PKCE parameters
	if err := s.validatePKCEParams(params); err != nil {
		return nil, err
	}

	// Generate authorization code
	authCode, err := s.crypto.GenerateRandomString(s.config.AuthCodeLength)
	if err != nil {
		return nil, &utils.OAuthError{
			Code:        "server_error",
			Description: "failed to generate authorization code",
		}
	}

	// Create authorization code request
	now := time.Now()
	authRequest := &models.AuthorizationCodeRequest{
		AuthorizationCodeRequestParams: *params,
		AuthCode:                       authCode,
		UserID:                         userID,
		Used:                           false,
		ExpiresAt:                      now.Add(s.config.AuthCodeDuration),
		CreatedAt:                      now,
	}

	// Store authorization code in database
	if err := s.db.StoreAuthorizationCode(authRequest); err != nil {
		return nil, &utils.OAuthError{
			Code:        "server_error",
			Description: "failed to store authorization code",
		}
	}

	return authRequest, nil
}

// ValidateAuthorizationCode validates an authorization code and returns the associated request
func (s *PKCEService) ValidateAuthorizationCode(code, clientID, redirectURI string) (*models.AuthorizationCodeRequest, error) {
	if code == "" {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "authorization code is required",
		}
	}

	// Retrieve authorization code
	authRequest, err := s.db.GetAuthorizationCode(code)
	if err != nil {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "invalid authorization code",
		}
	}

	// Validate code hasn't been used
	if authRequest.Used {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "authorization code has already been used",
		}
	}

	// Validate code hasn't expired
	if time.Now().After(authRequest.ExpiresAt) {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "authorization code has expired",
		}
	}

	// Validate client ID matches
	if authRequest.ClientID != clientID {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "client_id mismatch",
		}
	}

	// Validate redirect URI matches
	if authRequest.RedirectURI != redirectURI {
		return nil, &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "redirect_uri mismatch",
		}
	}

	return authRequest, nil
}

// ValidateCodeVerifier validates the code verifier against the code challenge
func (s *PKCEService) ValidateCodeVerifier(authRequest *models.AuthorizationCodeRequest, codeVerifier string) error {
	if authRequest.CodeChallenge == "" {
		// No PKCE used, which is okay if not required
		if s.config.RequirePKCE {
			return &utils.OAuthError{
				Code:        "invalid_grant",
				Description: "PKCE is required but code_challenge was not provided",
			}
		}
		return nil
	}

	if codeVerifier == "" {
		return &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "code_verifier is required",
		}
	}

	// RFC 7636 - 4.1: code_verifier must be 43-128 characters of unreserved URI chars.
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "code_verifier must be between 43 and 128 characters",
		}
	}

	// Validate code verifier
	var hash []byte
	var err error
	var computedChallenge string

	codeChallengeMethod := strings.ToUpper(authRequest.CodeChallengeMethod)

	switch codeChallengeMethod {
	case "PLAIN":
		computedChallenge = codeVerifier
	case "MD5":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.MD5)
	case "SHA1":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA1)
	case "S224", "SHA224":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA224)
	case "S256", "SHA256":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA256)
	case "S384", "SHA384":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA384)
	case "S512", "SHA512":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA512)
	case "S3-224", "SHA3-224":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA3_224)
	case "S3-256", "SHA3-256":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA3_256)
	case "S3-384", "SHA3-384":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA3_384)
	case "S3-512", "SHA3-512":
		hash, err = s.hasher.HashBytesRaw([]byte(codeVerifier), cryptography.SHA3_512)
	case "SHAKE128":
		// 32-byte (256-bit) output → 43 base64url chars
		hash, err = s.hasher.ShakeHashRaw([]byte(codeVerifier), cryptography.SHAKE128, 32)
	case "SHAKE256":
		// 32-byte (256-bit) output → 43 base64url chars.
		// Must match the client (pkce.ts uses shake256(data, { dkLen: 32 })).
		// Previously used 64 bytes which caused a mismatch with the client.
		hash, err = s.hasher.ShakeHashRaw([]byte(codeVerifier), cryptography.SHAKE256, 32)
	default:
		return &utils.OAuthError{
			Code:        "invalid_request",
			Description: "unsupported code_challenge_method",
		}
	}

	// Handle hashing errors
	if err != nil {
		return &utils.OAuthError{
			Code:        "server_error",
			Description: "failed to compute code challenge",
		}
	}

	// Encode hash if not using plain method
	if codeChallengeMethod != "PLAIN" {
		computedChallenge = base64.RawURLEncoding.EncodeToString(hash)
	}

	// Use constant-time comparison to prevent timing attacks that could reveal
	// information about the expected code_challenge value (RFC 7636 - 7.5).
	if subtle.ConstantTimeCompare([]byte(computedChallenge), []byte(authRequest.CodeChallenge)) != 1 {
		return &utils.OAuthError{
			Code:        "invalid_grant",
			Description: "code_verifier does not match code_challenge",
		}
	}

	return nil
}

// MarkAuthorizationCodeAsUsed marks an authorization code as used
func (s *PKCEService) MarkAuthorizationCodeAsUsed(authCode string) error {
	authRequest, err := s.db.GetAuthorizationCode(authCode)
	if err != nil {
		return err
	}

	authRequest.Used = true
	return s.db.UpdateAuthorizationCode(authRequest)
}

// validatePKCEParams validates PKCE parameters
func (s *PKCEService) validatePKCEParams(params *models.AuthorizationCodeRequestParams) error {
	// If PKCE is required, validate code_challenge
	if s.config.RequirePKCE && params.CodeChallenge == "" {
		return &utils.OAuthError{
			Code:        "invalid_request",
			Description: "code_challenge is required",
		}
	}

	// If code_challenge is provided, validate code_challenge_method
	if params.CodeChallenge != "" {
		if params.CodeChallengeMethod == "" {
			// RFC 7636 - 4.3: if the client omits code_challenge_method the server
			// MAY default to "plain". We default to "S256" because "plain" provides
			// no protection against interception of the authorization code.
			params.CodeChallengeMethod = "S256"
		} else {
			params.CodeChallengeMethod = strings.ToUpper(params.CodeChallengeMethod)
		}

		// Validate method is allowed
		methodAllowed := false
		for _, allowed := range s.config.AllowedMethods {
			if params.CodeChallengeMethod == allowed {
				methodAllowed = true
				break
			}
		}

		if !methodAllowed {
			return &utils.OAuthError{
				Code:        "invalid_request",
				Description: "unsupported code_challenge_method: " + params.CodeChallengeMethod,
			}
		}

		// Validate code_challenge format
		if err := s.validateCodeChallenge(params.CodeChallenge, params.CodeChallengeMethod); err != nil {
			return err
		}
	}

	return nil
}

// validateCodeChallenge validates the format of a code challenge.
//
// NOTE: The 43–128 character range from RFC 7636 §4.1 applies to code_verifier,
// NOT code_challenge.  The challenge length is determined by the hash algorithm:
//
//   SHA-224 / SHA3-224           → 28 bytes → 38 base64url chars
//   SHA-256 / SHA3-256 / SHAKE*  → 32 bytes → 43 base64url chars
//   SHA-384 / SHA3-384           → 48 bytes → 64 base64url chars
//   SHA-512 / SHA3-512           → 64 bytes → 86 base64url chars
//   plain                        → same length as verifier (43–128 chars)
//
// We only enforce non-empty and an absolute upper bound of 128 characters.
func (s *PKCEService) validateCodeChallenge(challenge, method string) error {
	if len(challenge) == 0 || len(challenge) > 128 {
		return &utils.OAuthError{
			Code:        "invalid_request",
			Description: "code_challenge must be between 1 and 128 characters",
		}
	}

	// For hashed methods the challenge is base64url-encoded output — validate it.
	// For "plain" the challenge is the raw code_verifier, which follows the RFC 7636
	// §4.1 unreserved-character alphabet (A-Z a-z 0-9 - . _ ~).  The characters '.'
	// and '~' are valid verifier chars but are NOT valid base64url, so applying the
	// base64url check here would incorrectly reject valid plain challenges.
	if method != "PLAIN" && !isBase64URL(challenge) {
		return &utils.OAuthError{
			Code:        "invalid_request",
			Description: "code_challenge must be base64url encoded",
		}
	}

	return nil
}

// isBase64URL checks if a string is valid base64url encoding
func isBase64URL(s string) bool {
	// Base64URL uses A-Z, a-z, 0-9, -, _ and no padding
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// GenerateCodeVerifierAndChallenge generates a code verifier and challenge for PKCE
// This is a helper function for clients.
// algorithm specifies the hash algorithm to use. If empty, defaults to SHA256.
// Supported algorithms: SHA224, SHA256, SHA384, SHA512, SHA3-224, SHA3-256, SHA3-384, SHA3-512
func GenerateCodeVerifierAndChallenge(algorithm string) (verifier, challenge string, err error) {
	crypto := &cryptography.DefaultCryptoHelper{}
	hasher := &cryptography.DefaultHasher{}

	// Default to SHA256 if no algorithm specified
	if algorithm == "" {
		algorithm = cryptography.SHA256
	}

	// Generate 43-128 character verifier (using 64 for good entropy)
	verifier, err = crypto.GenerateRandomString(64)
	if err != nil {
		return "", "", err
	}

	// Compute challenge using the specified hashing algorithm
	hash, err := hasher.HashBytesRaw([]byte(verifier), algorithm)
	if err != nil {
		return "", "", err
	}
	challenge = base64.RawURLEncoding.EncodeToString(hash)

	return verifier, challenge, nil
}

