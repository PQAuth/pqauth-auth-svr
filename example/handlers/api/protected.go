package api

import (
	"strings"

	"github.com/PQAuth/pqauth-core/example/types"

	"github.com/gofiber/fiber/v2"
)

// AuthMiddleware validates JWT access tokens
func AuthMiddleware(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Get token from Authorization header
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "unauthorized",
				"error_description": "Missing authorization header",
			})
		}

		// Extract Bearer token
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "unauthorized",
				"error_description": "Invalid authorization header format",
			})
		}

		token := parts[1]

		// Validate token
		accessToken, err := services.AccessToken.ValidateAccessToken(token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error":             "invalid_token",
				"error_description": err.Error(),
			})
		}

		// Store token info in context
		c.Locals("access_token", accessToken)
		c.Locals("user_id", accessToken.UserID)
		c.Locals("client_id", accessToken.ClientID)
		c.Locals("scope", accessToken.Scope)

		return c.Next()
	}
}

// HandleProtected is an example protected endpoint
func HandleProtected() fiber.Handler {
	return func(c *fiber.Ctx) error {
		userID := c.Locals("user_id")
		scope := c.Locals("scope")

		return c.JSON(fiber.Map{
			"message": "This is a protected resource",
			"user_id": userID,
			"scope":   scope,
		})
	}
}

// HandleProfile returns user profile information
func HandleProfile(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		userID := c.Locals("user_id")
		if userID == nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "User not authenticated",
			})
		}

		user, err := services.User.GetUser(userID.(string))
		if err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
				"error": "User not found",
			})
		}

		// Return user profile (exclude sensitive data)
		return c.JSON(fiber.Map{
			"user_id":  user.ID,
			"username": user.Username,
			"email":    user.Email,
		})
	}
}
