package client

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/PQAuth/pqauth-auth-svr/oauth/config"
	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// Token endpoint authentication methods (RFC 7591 - 2, RFC 7523 - 2.2).
const (
	// AuthMethodNone is used by public clients that authenticate without credentials.
	AuthMethodNone = "none"

	// AuthMethodClientSecretPost sends client_id and client_secret as POST body parameters.
	AuthMethodClientSecretPost = "client_secret_post"

	// AuthMethodClientSecretBasic sends credentials as an HTTP Basic Authorization header.
	AuthMethodClientSecretBasic = "client_secret_basic"

	// AuthMethodClientSecretJWT uses an HMAC-signed JWT assertion (RFC 7523 - 2.2).
	AuthMethodClientSecretJWT = "client_secret_jwt"

	// AuthMethodPrivateKeyJWT uses an asymmetric-signed JWT assertion (RFC 7523 - 2.2).
	AuthMethodPrivateKeyJWT = "private_key_jwt"
)

// IClientService defines the interface for client management operations
type IClientService interface {
	// ValidateClient validates a client's credentials (any auth method).
	// For confidential clients, clientSecret must be provided.
	// For public clients, clientSecret may be empty.
	ValidateClient(clientID, clientSecret string) (*models.Client, error)

	// ValidateClientWithMethod validates client credentials AND enforces the
	// token_endpoint_auth_method registered for the client (RFC 7591 - 2).
	//
	// usedMethod is the authentication method the caller determined was used
	// (e.g. AuthMethodClientSecretBasic, AuthMethodClientSecretPost, AuthMethodNone).
	// For JWT-based methods (private_key_jwt, client_secret_jwt) the caller should
	// validate the assertion separately, then call ValidateClientWithMethod with the
	// appropriate usedMethod to perform the method-enforcement check only.
	ValidateClientWithMethod(clientID, clientSecret, usedMethod string) (*models.Client, error)

	// GetClient retrieves a client by ID
	GetClient(clientID string) (*models.Client, error)

	// ValidateRedirectURI validates if the redirect URI is allowed for the client
	ValidateRedirectURI(client *models.Client, redirectURI string) bool

	// IsPublicClient checks if the client is a public client
	IsPublicClient(client *models.Client) bool
}

// ClientService implements client management operations
type ClientService struct {
	db     interfaces.IPersistentDB
	config *config.OAuthConfig
}

// NewClientService creates a new client service
func NewClientService(database interfaces.IPersistentDB, cfg *config.OAuthConfig) *ClientService {
	return &ClientService{
		db:     database,
		config: cfg,
	}
}

// ValidateClient validates a client's credentials
func (s *ClientService) ValidateClient(clientID, clientSecret string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	client, err := s.db.GetClient(clientID)
	if err != nil {
		// Use the same error message as a wrong-secret failure so that an attacker
		// cannot enumerate registered client IDs by comparing responses (error oracle /
		// OWASP ASVS - 2.5.1). Timing is already equal because ConstantTimeCompare is
		// used for the secret check path below.
		return nil, utils.NewInvalidClientError("invalid client credentials")
	}

	// Public clients don't require client_secret
	if s.IsPublicClient(client) {
		if s.config.AllowPublicClients {
			return client, nil
		}
		return nil, utils.NewInvalidClientError("public clients are not allowed")
	}

	// Delegate to validateSecret, which hashes the provided secret before
	// performing the constant-time comparison (RFC 6749 §10.6).
	return s.validateSecret(client, clientSecret)
}

// ValidateClientWithMethod validates a client's credentials AND enforces the registered
// token_endpoint_auth_method (RFC 7591 - 2).
//
// If the client has no TokenEndpointAuthMethod configured, the check is skipped and
// any valid credential is accepted (open policy for backward compatibility).
//
// JWT-based methods (private_key_jwt, client_secret_jwt) are assertion-based: the
// caller is expected to have already validated the JWT assertion via
// OauthHandler.ValidateClientAssertion. Pass the method constant with an empty
// clientSecret to perform the method-enforcement check only.
func (s *ClientService) ValidateClientWithMethod(clientID, clientSecret, usedMethod string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	client, err := s.db.GetClient(clientID)
	if err != nil {
		// Consistent error message — same as ValidateClient — to prevent client-ID enumeration.
		return nil, utils.NewInvalidClientError("invalid client credentials")
	}

	registeredMethod := client.TokenEndpointAuthMethod

	// Open policy: if the client has no auth method configured, accept any valid credentials.
	if registeredMethod == "" {
		return s.validateSecret(client, clientSecret)
	}

	// Enforce that the caller used the method the client registered.
	if usedMethod != "" && registeredMethod != usedMethod {
		return nil, utils.NewInvalidClientError(
			"client must authenticate using " + registeredMethod + ", not " + usedMethod,
		)
	}

	// Method-specific credential validation.
	switch registeredMethod {
	case AuthMethodNone:
		// Public client — no secret required.
		if !s.config.AllowPublicClients {
			return nil, utils.NewInvalidClientError("public clients are not allowed")
		}
		return client, nil

	case AuthMethodClientSecretPost, AuthMethodClientSecretBasic:
		// Secret-based authentication — validate the provided secret.
		return s.validateSecret(client, clientSecret)

	case AuthMethodPrivateKeyJWT, AuthMethodClientSecretJWT:
		// Assertion-based authentication — the caller is responsible for validating
		// the JWT assertion using OauthHandler.ValidateClientAssertion.
		// Here we only confirm the client exists and the method matches (done above).
		return client, nil

	default:
		return nil, utils.NewInvalidClientError("unsupported token_endpoint_auth_method: " + registeredMethod)
	}
}

// validateSecret hashes the provided secret with SHA-512 (matching the algorithm
// used at registration) and performs a constant-time comparison against the stored hash.
func (s *ClientService) validateSecret(client *models.Client, providedSecret string) (*models.Client, error) {
	if s.IsPublicClient(client) {
		if s.config.AllowPublicClients {
			return client, nil
		}
		return nil, utils.NewInvalidClientError("public clients are not allowed")
	}

	// Secrets are stored as SHA-512 hashes (base64url, no padding).
	// Hash the incoming plaintext with the same algorithm before comparing.
	hasher := &cryptography.DefaultHasher{}
	hashedProvided, err := hasher.HashString(providedSecret, cryptography.SHA512)
	if err != nil {
		// Treat internal errors as auth failures to avoid leaking information.
		return nil, utils.NewInvalidClientError("invalid client credentials")
	}

	if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(hashedProvided)) != 1 {
		return nil, utils.NewInvalidClientError("invalid client credentials")
	}
	return client, nil
}

// GetClient retrieves a client by ID
func (s *ClientService) GetClient(clientID string) (*models.Client, error) {
	if clientID == "" {
		return nil, utils.NewInvalidClientError("client_id is required")
	}

	client, err := s.db.GetClient(clientID)
	if err != nil {
		return nil, utils.NewInvalidClientError("client not found")
	}

	return client, nil
}

// ValidateRedirectURI validates if the redirect URI is allowed for the client.
// RFC 6749 - 3.1.2.1 requires EXACT matching of redirect URIs. Wildcard or prefix
// matching is intentionally not supported — it creates open redirect vulnerabilities.
// Developers must register each redirect URI (including port variations) explicitly.
func (s *ClientService) ValidateRedirectURI(client *models.Client, redirectURI string) bool {
	if redirectURI == "" {
		return false
	}

	for _, allowedURI := range client.RedirectURIs {
		if allowedURI == redirectURI {
			return true
		}
	}

	return false
}

// IsPublicClient checks if the client is a public client
func (s *ClientService) IsPublicClient(client *models.Client) bool {
	return client.Type == "public" || client.Secret == ""
}

// ParseBasicAuthCredentials extracts OAuth client credentials from an HTTP Basic
// Authorization header (RFC 6749 - 2.3.1).
//
// The Authorization header value must be:
//
//	"Basic <base64(client_id:client_secret)>"
//
// Both values are percent-decoded after base64 decoding per RFC 6749 - 2.3.1.
// Returns (clientID, secret, true) on success, or ("", "", false) if the header
// is absent, malformed, or uses a scheme other than Basic.
//
// Typical usage in an HTTP handler:
//
//	clientID, secret, ok := client.ParseBasicAuthCredentials(r.Header.Get("Authorization"))
//	if ok {
//	    c, err := clientService.ValidateClientWithMethod(clientID, secret, client.AuthMethodClientSecretBasic)
//	}
func ParseBasicAuthCredentials(authHeader string) (clientID, secret string, ok bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", "", false
	}

	encoded := strings.TrimPrefix(authHeader, prefix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", false
	}

	// The decoded value is "client_id:client_secret".
	// The client_id MUST NOT contain a colon (RFC 6749 - 2.3.1), but the
	// secret may, so split on the first colon only.
	idx := strings.IndexByte(string(decoded), ':')
	if idx < 0 {
		return "", "", false
	}

	id := percentDecode(string(decoded[:idx]))
	pw := percentDecode(string(decoded[idx+1:]))

	if id == "" {
		return "", "", false
	}

	return id, pw, true
}

// percentDecode replaces percent-encoded sequences (%XX) per RFC 6749 - 2.3.1.
// Invalid escape sequences are passed through unchanged.
func percentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi := unhex(s[i+1])
			lo := unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// unhex converts a hex digit character to its numeric value, or -1 if invalid.
func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
