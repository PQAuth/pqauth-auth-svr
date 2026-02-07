package appconfig

import (
	"github.com/PQAuth/pqauth-core/example/handlers/api"
	"github.com/PQAuth/pqauth-core/example/handlers/auth"
	"github.com/PQAuth/pqauth-core/example/handlers/oauth"
	"github.com/PQAuth/pqauth-core/example/types"

	"github.com/gofiber/fiber/v2"
)

// SetupRoutes configures all application routes
func SetupRoutes(app *fiber.App, services *types.OAuthServices, cfg *types.Config) {
	// OAuth 2.0 Authorization Server routes
	oauthGroup := app.Group("/oauth")

	// Authorization endpoint (RFC 6749 Section 3.1)
	oauthGroup.Get("/authorize", oauth.HandleAuthorize(services))
	oauthGroup.Post("/authorize", oauth.HandleAuthorizePost(services))

	// Token endpoint (RFC 6749 Section 3.2)
	oauthGroup.Post("/token", oauth.HandleToken(services))

	// Token introspection (RFC 7662)
	oauthGroup.Post("/introspect", oauth.HandleIntrospect(services))

	// Token revocation (RFC 7009)
	oauthGroup.Post("/revoke", oauth.HandleRevoke(services))

	// JWKS endpoint (RFC 7517)
	oauthGroup.Get("/.well-known/jwks.json", oauth.HandleJWKS(services))

	// OAuth metadata (RFC 8414)
	app.Get("/.well-known/oauth-authorization-server", oauth.HandleMetadata(cfg))

	// OAuth setup/testing page
	oauthGroup.Get("/setup", auth.HandleSetupPage())

	// User authentication pages
	oauthGroup.Get("/login", auth.HandleLoginPage())
	oauthGroup.Post("/login", auth.HandleLogin(services))
	oauthGroup.Get("/consent", auth.HandleConsentPage())
	oauthGroup.Post("/consent", auth.HandleConsent(services))

	// Client management (for demo purposes)
	clients := app.Group("/api/clients")
	clients.Post("/", api.HandleCreateClient(services))
	clients.Get("/:clientId", api.HandleGetClient(services))

	// User management (for demo purposes)
	users := app.Group("/api/users")
	users.Post("/", api.HandleCreateUser(services))
	users.Get("/:userId", api.HandleGetUser(services))

	// Protected resource example
	apiGroup := app.Group("/api")
	apiGroup.Use(api.AuthMiddleware(services))
	apiGroup.Get("/profile", api.HandleProfile(services))
	apiGroup.Get("/protected", api.HandleProtected())

	// Health check
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy"})
	})
}
