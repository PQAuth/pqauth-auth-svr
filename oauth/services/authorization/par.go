package authorization

import (
	"fmt"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// PARConfig holds configuration for the Pushed Authorization Request service.
type PARConfig struct {
	// RequestURILifetime is how long a request_uri is valid for use at the authorization
	// endpoint. RFC 9126 recommends between 5 and 600 seconds. Default: 60 seconds.
	RequestURILifetime time.Duration

	// RequestURIPrefix is the URN prefix for generated request_uri values.
	// Default: "urn:ietf:params:oauth:request_uri:"
	RequestURIPrefix string
}

// IPARService defines the interface for Pushed Authorization Requests (RFC 9126).
//
// PAR improves security by moving authorization parameters out of the browser
// redirect URL and into a direct client-to-server HTTPS call. The authorization
// endpoint then accepts a request_uri reference instead of raw parameters.
//
// SDK role: the service handles storage and lifecycle of pushed requests.
// Application code is responsible for:
//   - Authenticating the client before calling PushAuthorizationRequest
//   - Accepting request_uri at the authorization endpoint and calling ResolvePushedRequest
//   - Passing the resolved params into OauthHandler.AuthorizeEndpoint
type IPARService interface {
	// PushAuthorizationRequest stores the authorization parameters and returns a
	// short-lived request_uri that the client can use at the authorization endpoint.
	PushAuthorizationRequest(clientID string, params *models.AuthorizationCodeRequestParams) (*models.PushedAuthorizationResponse, error)

	// ResolvePushedRequest retrieves and validates a pushed authorization request by
	// its request_uri. Returns an error if the request_uri has expired, has already
	// been used, or does not belong to the given client.
	// Marks the request as used so it cannot be replayed.
	ResolvePushedRequest(requestURI string, clientID string) (*models.AuthorizationCodeRequestParams, error)

	// DeletePushedRequest explicitly removes a pushed authorization request.
	// Useful for cleanup or when a client cancels an in-flight authorization.
	DeletePushedRequest(requestURI string) error
}

// PARService implements IPARService
type PARService struct {
	db     interfaces.IPersistentDB
	crypto cryptography.CryptoHelper
	config *PARConfig
}

// NewPARService creates a new PARService.
func NewPARService(db interfaces.IPersistentDB, crypto cryptography.CryptoHelper, config *PARConfig) *PARService {
	if config == nil {
		config = &PARConfig{}
	}
	if config.RequestURILifetime <= 0 {
		config.RequestURILifetime = 60 * time.Second
	}
	if config.RequestURIPrefix == "" {
		config.RequestURIPrefix = "urn:ietf:params:oauth:request_uri:"
	}
	return &PARService{db: db, crypto: crypto, config: config}
}

// PushAuthorizationRequest stores authorization params and returns a request_uri.
func (s *PARService) PushAuthorizationRequest(clientID string, params *models.AuthorizationCodeRequestParams) (*models.PushedAuthorizationResponse, error) {
	if clientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}
	if params == nil {
		return nil, utils.NewInvalidRequestError("authorization parameters are required")
	}

	// Generate a unique random token for the request_uri
	token, err := s.crypto.GenerateRandomString(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate request_uri token: %w", err)
	}
	requestURI := s.config.RequestURIPrefix + token

	now := time.Now().UTC()
	expiresAt := now.Add(s.config.RequestURILifetime)

	req := &models.PushedAuthorizationRequest{
		RequestURI: requestURI,
		ClientID:   clientID,
		Params:     params,
		ExpiresAt:  expiresAt,
		Used:       false,
		CreatedAt:  now,
	}

	if err := s.db.StorePushedAuthRequest(req); err != nil {
		return nil, fmt.Errorf("failed to store pushed auth request: %w", err)
	}

	return &models.PushedAuthorizationResponse{
		RequestURI: requestURI,
		ExpiresIn:  int64(s.config.RequestURILifetime.Seconds()),
	}, nil
}

// ResolvePushedRequest retrieves and marks as used a pushed authorization request.
func (s *PARService) ResolvePushedRequest(requestURI string, clientID string) (*models.AuthorizationCodeRequestParams, error) {
	if requestURI == "" {
		return nil, utils.NewInvalidRequestError("request_uri is required")
	}
	if clientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	req, err := s.db.GetPushedAuthRequest(requestURI)
	if err != nil {
		return nil, utils.NewInvalidRequestError("request_uri not found or expired")
	}

	// Validate ownership — prevent cross-client request_uri reuse
	if req.ClientID != clientID {
		return nil, utils.NewInvalidRequestError("request_uri does not belong to this client")
	}

	// Check expiry
	if time.Now().UTC().After(req.ExpiresAt) {
		_ = s.db.DeletePushedAuthRequest(requestURI)
		return nil, utils.NewInvalidRequestError("request_uri has expired")
	}

	// Enforce single-use (RFC 9126 - 2.2)
	if req.Used {
		return nil, utils.NewInvalidRequestError("request_uri has already been used")
	}

	// Mark as used
	req.Used = true
	if err := s.db.UpdatePushedAuthRequest(req); err != nil {
		return nil, fmt.Errorf("failed to mark pushed auth request as used: %w", err)
	}

	return req.Params, nil
}

// DeletePushedRequest explicitly removes a pushed authorization request.
func (s *PARService) DeletePushedRequest(requestURI string) error {
	if requestURI == "" {
		return utils.NewInvalidRequestError("request_uri is required")
	}
	return s.db.DeletePushedAuthRequest(requestURI)
}
