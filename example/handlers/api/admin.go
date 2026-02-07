package api

import (
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/example/types"
	"github.com/PQAuth/pqauth-core/models"

	"github.com/gofiber/fiber/v2"
)

// HandleCreateClient creates a new OAuth client
func HandleCreateClient(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		var req struct {
			Name         string   `json:"name"`
			RedirectURIs []string `json:"redirect_uris"`
			Type         string   `json:"type"` // "public" or "confidential"
		}

		if err := c.BodyParser(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": "Invalid request body",
			})
		}

		// Validate input
		if req.Name == "" || len(req.RedirectURIs) == 0 {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": "name and redirect_uris are required",
			})
		}

		if req.Type == "" {
			req.Type = "confidential"
		}

		// Generate client ID and secret
		clientID, err := services.Crypto.GenerateRandomString(32)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": "Failed to generate client ID",
			})
		}

		var clientSecret string
		if req.Type == "confidential" {
			clientSecret, err = services.Crypto.GenerateRandomString(48)
			if err != nil {
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
					"error": "Failed to generate client secret",
				})
			}
		}

		// Create client
		client := &models.Client{
			ID:           clientID,
			Secret:       clientSecret,
			RedirectURIs: req.RedirectURIs,
			Name:         req.Name,
			Type:         req.Type,
			CreatedAt:    time.Now(),
		}

		if err := services.DB.StoreClient(client); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": err.Error(),
			})
		}

		// Return client info (include secret only for confidential clients)
		response := fiber.Map{
			"client_id":     client.ID,
			"name":          client.Name,
			"type":          client.Type,
			"redirect_uris": client.RedirectURIs,
			"created_at":    client.CreatedAt,
		}

		if req.Type == "confidential" {
			response["client_secret"] = clientSecret
		}

		return c.Status(fiber.StatusCreated).JSON(response)
	}
}

// HandleGetClient retrieves a client by ID
func HandleGetClient(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		clientID := c.Params("clientId")

		client, err := services.Client.GetClient(clientID)
		if err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
				"error": "Client not found",
			})
		}

		// Return client info (exclude secret)
		return c.JSON(fiber.Map{
			"client_id":     client.ID,
			"name":          client.Name,
			"type":          client.Type,
			"redirect_uris": client.RedirectURIs,
			"created_at":    client.CreatedAt,
		})
	}
}

// HandleCreateUser creates a new user (for demo purposes)
func HandleCreateUser(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}

		if err := c.BodyParser(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": "Invalid request body",
			})
		}

		// Validate input
		if req.Username == "" || req.Email == "" || req.Password == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": "username, email, and password are required",
			})
		}

		// Generate user ID
		userID, err := services.Crypto.GenerateRandomString(16)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": "Failed to generate user ID",
			})
		}

		// Hash password
		hashedPassword, err := services.Hasher.Hash([]byte(req.Password), cryptography.SHA3_256)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": "Failed to hash password",
			})
		}

		// Create user
		user := &models.User{
			ID:        userID,
			Username:  req.Username,
			Email:     req.Email,
			Password:  string(hashedPassword),
			CreatedAt: time.Now(),
		}

		if err := services.DB.StoreUser(user); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error": err.Error(),
			})
		}

		// Return user info (exclude password)
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{
			"user_id":    user.ID,
			"username":   user.Username,
			"email":      user.Email,
			"created_at": user.CreatedAt,
		})
	}
}

// HandleGetUser retrieves a user by ID
func HandleGetUser(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		userID := c.Params("userId")

		user, err := services.User.GetUser(userID)
		if err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
				"error": "User not found",
			})
		}

		// Return user info (exclude password)
		return c.JSON(fiber.Map{
			"user_id":    user.ID,
			"username":   user.Username,
			"email":      user.Email,
			"created_at": user.CreatedAt,
		})
	}
}
