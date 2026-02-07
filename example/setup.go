package main

import (
	"fmt"
	"log"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/example/appconfig"
	"github.com/PQAuth/pqauth-core/example/types"
	"github.com/PQAuth/pqauth-core/models"

	"github.com/joho/godotenv"
)

func main() {
	fmt.Println("=================================================")
	fmt.Println("PQAuth Database Setup Utility")
	fmt.Println("=================================================")
	fmt.Println()

	// Load environment variables
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using system environment variables")
	}

	// Initialize configuration
	config := appconfig.LoadConfig()

	// Initialize database connections
	db, cache, err := appconfig.InitDatabase(config)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Disconnect()
	defer cache.Disconnect()

	// Initialize OAuth services
	services, err := appconfig.InitOAuth(config, db, cache)
	if err != nil {
		log.Fatalf("Failed to initialize OAuth: %v", err)
	}

	fmt.Println("✓ Connected to database")
	fmt.Println()

	// Setup default user
	if err := setupDefaultUser(services); err != nil {
		log.Fatalf("Failed to setup default user: %v", err)
	}

	// Setup OAuth clients
	if err := setupOAuthClients(services); err != nil {
		log.Fatalf("Failed to setup OAuth clients: %v", err)
	}

	fmt.Println()
	fmt.Println("=================================================")
	fmt.Println("Database Setup Complete!")
	fmt.Println("=================================================")
	fmt.Println()
	fmt.Println("Default User Credentials:")
	fmt.Println("  Username: admin@example.com")
	fmt.Println("  Password: Admin123!")
	fmt.Println()
	fmt.Println("OAuth Clients:")
	fmt.Println("  1. Web Application Client")
	fmt.Println("  2. Mobile Application Client")
	fmt.Println("  3. SPA Application Client")
	fmt.Println()
	fmt.Println("Run 'go run setup.go list' to view client details")
}

// setupDefaultUser creates a default admin user if it doesn't exist
func setupDefaultUser(services *types.OAuthServices) error {
	userID := "admin-user-001"
	username := "admin@example.com"
	password := "Admin123!"

	// Hash password (must match algorithm used in ValidatePassword - SHA256)
	hasher := &cryptography.DefaultHasher{}
	hashedPassword, err := hasher.HashString(password, cryptography.SHA256)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Check if user already exists
	existingUser, err := services.User.GetUser(userID)
	userExists := (err == nil && existingUser != nil)

	// Create or update user
	user := &models.User{
		ID:       userID,
		Username: username,
		Email:    username,
		Password: hashedPassword,

		Extra: map[string]interface{}{
			"first_name": "Admin",
			"last_name":  "User",
			"role":       "admin",
		},
		CreatedAt: time.Now(),
	}

	if userExists {
		// Update existing user's password
		user.CreatedAt = existingUser.CreatedAt // Preserve original creation time
		if err := services.DB.UpdateUser(user); err != nil {
			return fmt.Errorf("failed to update user: %w", err)
		}
		fmt.Printf("✓ Updated user '%s' (ID: %s)\n", username, userID)
	} else {
		// Create new user
		if err := services.DB.StoreUser(user); err != nil {
			return fmt.Errorf("failed to create user: %w", err)
		}
		fmt.Printf("✓ Created user '%s' (ID: %s)\n", username, userID)
	}
	fmt.Printf("  Password: %s\n", password)
	return nil
}

// setupOAuthClients creates default OAuth clients if they don't exist
func setupOAuthClients(services *types.OAuthServices) error {
	clients := []struct {
		ID           string
		Name         string
		Type         string
		RedirectURIs []string
		Description  string
	}{
		{
			ID:           "web-app-client-001",
			Name:         "Web Application",
			Type:         "confidential",
			RedirectURIs: []string{"http://localhost:3000/callback", "http://localhost:3000/auth/callback"},
			Description:  "Server-side web application with client secret",
		},
		{
			ID:           "mobile-app-client-001",
			Name:         "Mobile Application",
			Type:         "public",
			RedirectURIs: []string{"myapp://callback", "http://localhost:8080/mobile/callback"},
			Description:  "Mobile app using PKCE for security",
		},
		{
			ID:           "spa-app-client-001",
			Name:         "Single Page Application",
			Type:         "public",
			RedirectURIs: []string{"http://localhost:5173/callback", "http://localhost:4200/callback"},
			Description:  "Browser-based SPA (React/Vue/Angular) using PKCE",
		},
	}

	for _, clientConfig := range clients {
		// Check if client already exists
		existingClient, err := services.Client.GetClient(clientConfig.ID)
		if err == nil && existingClient != nil {
			fmt.Printf("✓ Client '%s' already exists (ID: %s)\n", clientConfig.Name, clientConfig.ID)
			continue
		}

		// Generate client secret for confidential clients
		var clientSecret string
		if clientConfig.Type == "confidential" {
			secret, err := services.Crypto.GenerateRandomString(64)
			if err != nil {
				return fmt.Errorf("failed to generate client secret for %s: %w", clientConfig.Name, err)
			}

			// Hash the secret
			hasher := &cryptography.DefaultHasher{}
			hashedSecret, err := hasher.HashString(secret, cryptography.SHA512)
			if err != nil {
				return fmt.Errorf("failed to hash client secret for %s: %w", clientConfig.Name, err)
			}

			clientSecret = hashedSecret

			// Store the plain secret for display (in production, show this only once)
			fmt.Printf("✓ Created client '%s' (ID: %s)\n", clientConfig.Name, clientConfig.ID)
			fmt.Printf("  Type: %s\n", clientConfig.Type)
			fmt.Printf("  Description: %s\n", clientConfig.Description)
			fmt.Printf("  Client Secret: %s\n", secret)
			fmt.Printf("  Redirect URIs: %v\n", clientConfig.RedirectURIs)
		} else {
			fmt.Printf("✓ Created client '%s' (ID: %s)\n", clientConfig.Name, clientConfig.ID)
			fmt.Printf("  Type: %s (uses PKCE)\n", clientConfig.Type)
			fmt.Printf("  Description: %s\n", clientConfig.Description)
			fmt.Printf("  Redirect URIs: %v\n", clientConfig.RedirectURIs)
		}

		// Create client
		client := &models.Client{
			ID:           clientConfig.ID,
			Secret:       clientSecret,
			Name:         clientConfig.Name,
			Type:         clientConfig.Type,
			RedirectURIs: clientConfig.RedirectURIs,
			Extra: map[string]interface{}{
				"description": clientConfig.Description,
			},
			CreatedAt: time.Now(),
		}

		if err := services.DB.StoreClient(client); err != nil {
			return fmt.Errorf("failed to create client %s: %w", clientConfig.Name, err)
		}

		fmt.Println()
	}

	return nil
}
