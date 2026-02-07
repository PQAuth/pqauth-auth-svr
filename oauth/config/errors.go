package config

import "fmt"

// OAuthError represents an OAuth 2.0 error response
// Following RFC 6749 Section 5.2
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// Standard OAuth 2.0 error codes
const (
	// Authorization errors
	ErrorInvalidRequest          = "invalid_request"
	ErrorUnauthorizedClient      = "unauthorized_client"
	ErrorAccessDenied            = "access_denied"
	ErrorUnsupportedResponseType = "unsupported_response_type"
	ErrorInvalidScope            = "invalid_scope"
	ErrorServerError             = "server_error"
	ErrorTemporarilyUnavailable  = "temporarily_unavailable"

	// Token endpoint errors
	ErrorInvalidClient        = "invalid_client"
	ErrorInvalidGrant         = "invalid_grant"
	ErrorUnsupportedGrantType = "unsupported_grant_type"

	// Additional errors
	ErrorInvalidToken = "invalid_token"
	ErrorExpiredToken = "expired_token"
)

// Helper functions to create common errors
func NewInvalidRequestError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorInvalidRequest,
		Description: description,
	}
}

func NewInvalidClientError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorInvalidClient,
		Description: description,
	}
}

func NewInvalidGrantError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorInvalidGrant,
		Description: description,
	}
}

func NewInvalidTokenError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorInvalidToken,
		Description: description,
	}
}

func NewExpiredTokenError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorExpiredToken,
		Description: description,
	}
}

func NewAccessDeniedError(description string) *OAuthError {
	return &OAuthError{
		Code:        ErrorAccessDenied,
		Description: description,
	}
}
