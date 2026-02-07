package main

import (
	"log"
	"os"

	"github.com/PQAuth/pqauth-core/example/appconfig"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/joho/godotenv"
)

func main() {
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

	// Initialize OAuth handler
	oauthHandler, err := appconfig.InitOAuth(config, db, cache)
	if err != nil {
		log.Fatalf("Failed to initialize OAuth: %v", err)
	}

	// Create Fiber app
	fiberApp := fiber.New(fiber.Config{
		AppName:      "PQAuth OAuth 2.0 Server",
		ErrorHandler: CustomErrorHandler,
	})

	// Middleware
	fiberApp.Use(recover.New())
	fiberApp.Use(logger.New())
	fiberApp.Use(cors.New(cors.Config{
		AllowOrigins:     config.CORSOrigins,
		AllowCredentials: true,
	}))

	// Setup routes
	appconfig.SetupRoutes(fiberApp, oauthHandler, config)

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Starting OAuth 2.0 server on port %s", port)
	if err := fiberApp.Listen(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

// CustomErrorHandler handles errors globally
func CustomErrorHandler(c *fiber.Ctx, err error) error {
	code := fiber.StatusInternalServerError
	message := "Internal Server Error"

	if e, ok := err.(*fiber.Error); ok {
		code = e.Code
		message = e.Message
	}

	return c.Status(code).JSON(fiber.Map{
		"error":             "server_error",
		"error_description": message,
	})
}
