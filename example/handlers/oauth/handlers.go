package oauth

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/PQAuth/pqauth-core/example/types"
	"github.com/PQAuth/pqauth-core/models"

	"github.com/gofiber/fiber/v2"
)

// HandleAuthorize handles the authorization request (GET)
func HandleAuthorize(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Parse authorization request parameters
		params := &models.AuthorizationCodeRequestParams{
			ClientID:            c.Query("client_id"),
			ResponseType:        c.Query("response_type"),
			RedirectURI:         c.Query("redirect_uri"),
			Scope:               c.Query("scope"),
			State:               c.Query("state"),
			CodeChallenge:       c.Query("code_challenge"),
			CodeChallengeMethod: c.Query("code_challenge_method"),
		}

		// Validate parameters
		if params.ClientID == "" || params.RedirectURI == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":             "invalid_request",
				"error_description": "client_id and redirect_uri are required",
			})
		}

		if params.ResponseType != "code" {
			return RedirectError(c, params.RedirectURI, params.State, "unsupported_response_type", "Only 'code' response type is supported")
		}

		// Validate client
		_, err := services.Client.GetClient(params.ClientID)
		if err != nil {
			return RedirectError(c, params.RedirectURI, params.State, "invalid_client", "Client not found")
		}

		// Redirect to login page with parameters
		loginURL := fmt.Sprintf("/oauth/login?client_id=%s&redirect_uri=%s&scope=%s&state=%s&code_challenge=%s&code_challenge_method=%s",
			url.QueryEscape(params.ClientID),
			url.QueryEscape(params.RedirectURI),
			url.QueryEscape(params.Scope),
			url.QueryEscape(params.State),
			url.QueryEscape(params.CodeChallenge),
			url.QueryEscape(params.CodeChallengeMethod),
		)

		return c.Redirect(loginURL)
	}
}

// HandleAuthorizePost handles the authorization request after user consent (POST)
func HandleAuthorizePost(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Get user_id from form (set after login)
		userID := c.FormValue("user_id")
		if userID == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "access_denied",
				"error_description": "User not authenticated",
			})
		}

		// Parse authorization request
		params := &models.AuthorizationCodeRequestParams{
			ClientID:            c.FormValue("client_id"),
			ResponseType:        "code",
			RedirectURI:         c.FormValue("redirect_uri"),
			Scope:               c.FormValue("scope"),
			State:               c.FormValue("state"),
			CodeChallenge:       c.FormValue("code_challenge"),
			CodeChallengeMethod: c.FormValue("code_challenge_method"),
		}

		// Generate authorization code
		authCode, err := services.PKCE.GenerateAuthorizationCode(params, userID)
		if err != nil {
			return RedirectError(c, params.RedirectURI, params.State, "server_error", err.Error())
		}

		// Redirect back to client with authorization code
		redirectURL := fmt.Sprintf("%s?code=%s", params.RedirectURI, authCode.AuthCode)
		if params.State != "" {
			redirectURL += "&state=" + url.QueryEscape(params.State)
		}

		return c.Redirect(redirectURL)
	}
}

// HandleToken handles token requests (RFC 6749 Section 4.1.3)
func HandleToken(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		grantType := c.FormValue("grant_type")

		switch grantType {
		case "authorization_code":
			return handleAuthorizationCodeGrant(c, services)
		case "refresh_token":
			return handleRefreshTokenGrant(c, services)
		default:
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":             "unsupported_grant_type",
				"error_description": "Only authorization_code and refresh_token grant types are supported",
			})
		}
	}
}

func handleAuthorizationCodeGrant(c *fiber.Ctx, services *types.OAuthServices) error {
	code := c.FormValue("code")
	clientID := c.FormValue("client_id")
	clientSecret := c.FormValue("client_secret")
	redirectURI := c.FormValue("redirect_uri")
	codeVerifier := c.FormValue("code_verifier")

	// Validate client
	_, err := services.Client.ValidateClient(clientID, clientSecret)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":             "invalid_client",
			"error_description": err.Error(),
		})
	}

	// Validate authorization code
	authCode, err := services.PKCE.ValidateAuthorizationCode(code, clientID, redirectURI)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":             "invalid_grant",
			"error_description": err.Error(),
		})
	}

	// Validate code verifier (PKCE)
	if authCode.CodeChallenge != "" {
		if err := services.PKCE.ValidateCodeVerifier(authCode, codeVerifier); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":             "invalid_grant",
				"error_description": "Invalid code verifier",
			})
		}
	}

	// Mark code as used
	if err := services.PKCE.MarkAuthorizationCodeAsUsed(code); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":             "server_error",
			"error_description": err.Error(),
		})
	}

	// Parse scope
	var scope []string
	if authCode.Scope != "" {
		scope = strings.Split(authCode.Scope, " ")
	}

	// Generate access token
	accessToken, err := services.AccessToken.GenerateAccessToken(clientID, authCode.UserID, scope, services.SigningKey)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":             "server_error",
			"error_description": err.Error(),
		})
	}

	// Generate refresh token
	refreshToken, err := services.RefreshToken.GenerateRefreshToken(clientID, authCode.UserID, scope)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":             "server_error",
			"error_description": err.Error(),
		})
	}

	return c.JSON(fiber.Map{
		"access_token":  accessToken.Token,
		"token_type":    "Bearer",
		"expires_in":    accessToken.ExpiresIn,
		"refresh_token": refreshToken.TokenId,
		"scope":         authCode.Scope,
	})
}

func handleRefreshTokenGrant(c *fiber.Ctx, services *types.OAuthServices) error {
	refreshTokenID := c.FormValue("refresh_token")
	clientID := c.FormValue("client_id")
	clientSecret := c.FormValue("client_secret")

	// Validate client
	_, err := services.Client.ValidateClient(clientID, clientSecret)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":             "invalid_client",
			"error_description": err.Error(),
		})
	}

	// Validate refresh token
	oldToken, err := services.RefreshToken.ValidateRefreshToken(refreshTokenID)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":             "invalid_grant",
			"error_description": err.Error(),
		})
	}

	// Rotate refresh token
	newRefreshToken, err := services.RefreshToken.RotateRefreshToken(refreshTokenID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":             "server_error",
			"error_description": err.Error(),
		})
	}

	// Generate new access token
	accessToken, err := services.AccessToken.GenerateAccessToken(clientID, oldToken.UserID, oldToken.Scope, services.SigningKey)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":             "server_error",
			"error_description": err.Error(),
		})
	}

	return c.JSON(fiber.Map{
		"access_token":  accessToken.Token,
		"token_type":    "Bearer",
		"expires_in":    accessToken.ExpiresIn,
		"refresh_token": newRefreshToken.TokenId,
		"scope":         strings.Join(oldToken.Scope, " "),
	})
}

// HandleIntrospect handles token introspection (RFC 7662)
func HandleIntrospect(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := c.FormValue("token")
		if token == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":             "invalid_request",
				"error_description": "token is required",
			})
		}

		introspection, err := services.AccessToken.IntrospectToken(token)
		if err != nil {
			return c.JSON(fiber.Map{"active": false})
		}

		return c.JSON(introspection)
	}
}

// HandleRevoke handles token revocation (RFC 7009)
func HandleRevoke(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := c.FormValue("token")
		tokenTypeHint := c.FormValue("token_type_hint")

		if token == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":             "invalid_request",
				"error_description": "token is required",
			})
		}

		var err error
		if tokenTypeHint == "refresh_token" {
			err = services.RefreshToken.RevokeRefreshToken(token)
		} else {
			err = services.AccessToken.RevokeAccessToken(token)
		}

		// RFC 7009: Always return 200 even if token doesn't exist
		_ = err
		return c.SendStatus(fiber.StatusOK)
	}
}

// HandleJWKS returns the JWKS (JSON Web Key Set)
func HandleJWKS(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		jwks, err := services.JWKS.ToJSON()
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": "Failed to generate JWKS",
			})
		}

		c.Set("Content-Type", "application/json")
		return c.Send(jwks)
	}
}

// HandleMetadata returns OAuth 2.0 authorization server metadata (RFC 8414)
func HandleMetadata(cfg *types.Config) fiber.Handler {
	return func(c *fiber.Ctx) error {
		metadata := fiber.Map{
			"issuer":                                cfg.Issuer,
			"authorization_endpoint":                cfg.Issuer + "/oauth/authorize",
			"token_endpoint":                        cfg.Issuer + "/oauth/token",
			"jwks_uri":                              cfg.Issuer + "/oauth/.well-known/jwks.json",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
			"revocation_endpoint":                   cfg.Issuer + "/oauth/revoke",
			"introspection_endpoint":                cfg.Issuer + "/oauth/introspect",
			"code_challenge_methods_supported":      cfg.AllowedCodeChallengeMethods,
		}

		return c.JSON(metadata)
	}
}

// RedirectError redirects to client with error
func RedirectError(c *fiber.Ctx, redirectURI, state, errorCode, description string) error {
	redirectURL := fmt.Sprintf("%s?error=%s&error_description=%s",
		redirectURI,
		url.QueryEscape(errorCode),
		url.QueryEscape(description),
	)
	if state != "" {
		redirectURL += "&state=" + url.QueryEscape(state)
	}
	return c.Redirect(redirectURL)
}
