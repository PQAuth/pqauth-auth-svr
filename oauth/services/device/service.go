// Package device implements the OAuth 2.0 Device Authorization Grant (RFC 8628).
// It supports:
//   - Initiating a device authorization request (device + user code generation)
//   - Polling for authorization completion
//   - User-facing code validation and approval
//   - Revocation of device codes
package device

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
)

// userCodeAlphabet contains unambiguous uppercase characters for user codes.
// Excludes visually similar characters: 0/O, 1/I, B/8, S/5, Z/2.
const userCodeAlphabet = "ACDEFGHJKLMNPQRTUVWXY3467"

// IDeviceService defines the interface for the Device Authorization Grant
type IDeviceService interface {
	// InitiateDeviceAuthorization creates a new device code and user code pair.
	InitiateDeviceAuthorization(params *models.DeviceAuthorizationRequest) (*models.DeviceCode, error)

	// PollDeviceToken checks the current authorization state for a device code.
	// Returns the DeviceCode (with Authorized=true and UserID set) when approved.
	// Returns an OAuthError with appropriate RFC 8628 error codes otherwise.
	PollDeviceToken(deviceCode string, clientID string) (*models.DeviceCode, error)

	// ValidateUserCode looks up a pending device authorization by user code.
	// Used to display device details to the user before they approve.
	ValidateUserCode(userCode string) (*models.DeviceCode, error)

	// AuthorizeDeviceCode marks a device code as authorized by the given user.
	AuthorizeDeviceCode(userCode string, userID string) error

	// DenyDeviceCode marks a device code as denied by the user.
	DenyDeviceCode(userCode string) error

	// RevokeDeviceCode revokes a device code, preventing further polling.
	RevokeDeviceCode(deviceCode string) error
}

// DeviceConfig holds configuration for the device authorization service
type DeviceConfig struct {
	// CodeDuration is how long a device code remains valid. Default: 15 minutes.
	CodeDuration time.Duration
	// PollingInterval is the minimum seconds between polling requests. Default: 5.
	PollingInterval int64
	// UserCodeLength is the number of characters in the user-facing code. Default: 8.
	UserCodeLength int
	// VerificationURI is the URI where the user completes authorization.
	VerificationURI string
}

// DeviceService implements the Device Authorization Grant
type DeviceService struct {
	db     interfaces.IPersistentDB
	cache  interfaces.ICacheDB
	crypto cryptography.CryptoHelper
	config *DeviceConfig
}

// NewDeviceService creates a new DeviceService
func NewDeviceService(
	db interfaces.IPersistentDB,
	cache interfaces.ICacheDB,
	crypto cryptography.CryptoHelper,
	config *DeviceConfig,
) *DeviceService {
	if config == nil {
		config = &DeviceConfig{
			CodeDuration:    15 * time.Minute,
			PollingInterval: 5,
			UserCodeLength:  8,
		}
	}
	return &DeviceService{db: db, cache: cache, crypto: crypto, config: config}
}

// InitiateDeviceAuthorization creates a device code and a short user-friendly code.
func (s *DeviceService) InitiateDeviceAuthorization(params *models.DeviceAuthorizationRequest) (*models.DeviceCode, error) {
	if params.ClientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	now := time.Now()
	expiresAt := now.Add(s.config.CodeDuration)

	deviceCodeStr, err := s.crypto.GenerateRandomString(32)
	if err != nil {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to generate device code",
		}
	}

	userCode, err := s.generateUserCode(s.config.UserCodeLength)
	if err != nil {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to generate user code",
		}
	}

	verificationURIComplete := s.config.VerificationURI
	if verificationURIComplete != "" && userCode != "" {
		verificationURIComplete = fmt.Sprintf("%s?user_code=%s", s.config.VerificationURI, userCode)
	}

	dc := &models.DeviceCode{
		DeviceCode:              deviceCodeStr,
		UserCode:                userCode,
		VerificationURI:         s.config.VerificationURI,
		VerificationURIComplete: verificationURIComplete,
		ExpiresAt:               expiresAt,
		Interval:                s.config.PollingInterval,
		ClientID:                params.ClientID,
		Scope:                   params.Scope,
		Authorized:              false,
		Denied:                  false,
		Used:                    false,
		CreatedAt:               now,
	}

	if err := s.db.StoreDeviceCode(dc); err != nil {
		return nil, &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to store device code",
		}
	}

	return dc, nil
}

// PollDeviceToken checks whether the device has been authorized.
// Returns the DeviceCode if authorized, or an appropriate RFC 8628 error otherwise.
func (s *DeviceService) PollDeviceToken(deviceCode string, clientID string) (*models.DeviceCode, error) {
	if deviceCode == "" {
		return nil, utils.NewInvalidRequestError("device_code is required")
	}
	if clientID == "" {
		return nil, utils.NewInvalidRequestError("client_id is required")
	}

	dc, err := s.db.GetDeviceCode(deviceCode)
	if err != nil {
		return nil, utils.NewInvalidGrantError("device code not found")
	}

	// Verify code belongs to this client
	if dc.ClientID != clientID {
		return nil, utils.NewInvalidGrantError("device code was not issued to this client")
	}

	// Check expiry
	if time.Now().After(dc.ExpiresAt) {
		return nil, utils.NewExpiredTokenError("device code has expired")
	}

	// Check if already used
	if dc.Used {
		return nil, utils.NewInvalidGrantError("device code has already been used")
	}

	// Check if user denied — return immediately without enforcing polling interval
	// (RFC 8628 - 3.5: access_denied is a terminal state, not a polling variant).
	if dc.Denied {
		return nil, utils.NewAccessDeniedError("user denied the authorization request")
	}

	// If the user has already authorized the device, return the code immediately.
	// Do NOT enforce the polling interval here — the client must get their token
	// regardless of how fast they are polling at this point.
	if dc.Authorized {
		return dc, nil
	}

	// Authorization is still pending. Enforce the minimum polling interval now
	// (RFC 8628 - 3.5). If the client is polling too fast, return slow_down;
	// otherwise update the last-poll timestamp and return authorization_pending.
	if err := s.checkAndUpdatePollInterval(deviceCode); err != nil {
		return nil, err // slow_down
	}

	return nil, utils.NewAuthorizationPendingError("authorization pending")
}

// ValidateUserCode looks up and returns the pending device authorization for a given user code.
func (s *DeviceService) ValidateUserCode(userCode string) (*models.DeviceCode, error) {
	if userCode == "" {
		return nil, utils.NewInvalidRequestError("user_code is required")
	}

	dc, err := s.db.GetDeviceCodeByUserCode(strings.ToUpper(userCode))
	if err != nil {
		return nil, utils.NewInvalidGrantError("invalid or expired user code")
	}

	if time.Now().After(dc.ExpiresAt) {
		return nil, utils.NewExpiredTokenError("user code has expired")
	}

	if dc.Used || dc.Denied || dc.Authorized {
		return nil, utils.NewInvalidGrantError("user code is no longer valid")
	}

	return dc, nil
}

// AuthorizeDeviceCode marks a device code as authorized by a user.
func (s *DeviceService) AuthorizeDeviceCode(userCode string, userID string) error {
	if userCode == "" {
		return utils.NewInvalidRequestError("user_code is required")
	}
	if userID == "" {
		return utils.NewInvalidRequestError("user_id is required")
	}

	dc, err := s.db.GetDeviceCodeByUserCode(strings.ToUpper(userCode))
	if err != nil {
		return utils.NewInvalidGrantError("invalid or expired user code")
	}

	if time.Now().After(dc.ExpiresAt) {
		return utils.NewExpiredTokenError("user code has expired")
	}

	if dc.Used || dc.Denied || dc.Authorized {
		return utils.NewInvalidGrantError("user code is no longer valid")
	}

	dc.Authorized = true
	dc.UserID = userID

	if err := s.db.UpdateDeviceCode(dc); err != nil {
		return &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to authorize device code",
		}
	}

	return nil
}

// DenyDeviceCode marks a device code as denied by the user.
func (s *DeviceService) DenyDeviceCode(userCode string) error {
	if userCode == "" {
		return utils.NewInvalidRequestError("user_code is required")
	}

	dc, err := s.db.GetDeviceCodeByUserCode(strings.ToUpper(userCode))
	if err != nil {
		return utils.NewInvalidGrantError("invalid or expired user code")
	}

	if time.Now().After(dc.ExpiresAt) {
		return utils.NewExpiredTokenError("user code has expired")
	}

	if dc.Used || dc.Denied || dc.Authorized {
		return utils.NewInvalidGrantError("user code is no longer valid")
	}

	dc.Denied = true
	if err := s.db.UpdateDeviceCode(dc); err != nil {
		return &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to deny device code",
		}
	}

	return nil
}

// RevokeDeviceCode revokes a device code so it can no longer be polled.
func (s *DeviceService) RevokeDeviceCode(deviceCode string) error {
	if deviceCode == "" {
		return utils.NewInvalidRequestError("device_code is required")
	}

	dc, err := s.db.GetDeviceCode(deviceCode)
	if err != nil {
		// Already gone — treat as success per RFC 7009 semantics
		return nil
	}

	// Idempotent for terminal states
	if dc.Used || dc.Denied {
		return nil
	}

	dc.Denied = true
	if err := s.db.UpdateDeviceCode(dc); err != nil {
		return &utils.OAuthError{
			Code:        utils.ErrorServerError,
			Description: "failed to revoke device code",
		}
	}

	return nil
}

// checkAndUpdatePollInterval enforces the minimum polling interval (RFC 8628 - 3.5).
// The last poll time is tracked in the cache under key "device_poll:<deviceCode>".
func (s *DeviceService) checkAndUpdatePollInterval(deviceCode string) error {
	if s.cache == nil {
		return nil
	}

	cacheKey := "device_poll:" + deviceCode
	lastPollStr, err := s.cache.GetString(context.Background(), cacheKey)
	if err == nil && lastPollStr != "" {
		var lastPoll time.Time
		if parseErr := lastPoll.UnmarshalText([]byte(lastPollStr)); parseErr == nil {
			if time.Since(lastPoll) < time.Duration(s.config.PollingInterval)*time.Second {
				return utils.NewSlowDownError("polling too frequently")
			}
		}
	}

	// Update last poll timestamp. If this fails the polling interval cannot be
	// enforced for this request, which would allow the client to bypass the rate
	// limit. Return server_error so the client retries rather than skipping the check.
	nowBytes, _ := time.Now().MarshalText()
	if err := s.cache.SetString(context.Background(), cacheKey, string(nowBytes), &interfaces.CacheOptions{
		TTL: int(s.config.CodeDuration.Seconds()),
	}); err != nil {
		return &utils.OAuthError{Code: utils.ErrorServerError, Description: "failed to update polling interval"}
	}

	return nil
}

// generateUserCode generates a human-friendly user code of the given length,
// using only unambiguous uppercase characters (no 0/O, 1/I, etc.).
// Uses crypto/rand directly for uniform distribution across the alphabet.
func (s *DeviceService) generateUserCode(length int) (string, error) {
	alphabetLen := byte(len(userCodeAlphabet))
	result := make([]byte, length)
	randomBytes := make([]byte, length*2) // extra bytes to handle rejection sampling

	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes for user code: %w", err)
	}

	// Rejection sampling to avoid modulo bias: only accept bytes < largest multiple of alphabetLen
	maxAcceptable := byte(256 - (256 % int(alphabetLen)))
	written := 0
	for _, b := range randomBytes {
		if written >= length {
			break
		}
		if b < maxAcceptable {
			result[written] = userCodeAlphabet[b%alphabetLen]
			written++
		}
	}

	// Extremely unlikely, but fall back to re-rolling if we didn't collect enough
	for written < length {
		extra := make([]byte, 1)
		if _, err := rand.Read(extra); err != nil {
			return "", fmt.Errorf("failed to generate random bytes for user code: %w", err)
		}
		if extra[0] < maxAcceptable {
			result[written] = userCodeAlphabet[extra[0]%alphabetLen]
			written++
		}
	}

	return string(result), nil
}
