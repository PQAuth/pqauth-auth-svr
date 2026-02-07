package appconfig

import (
	"os"
	"strings"
	"time"

	"github.com/PQAuth/pqauth-core/example/types"
)

// LoadConfig loads configuration from environment variables
func LoadConfig() *types.Config {
	return &types.Config{
		Port:        getEnv("PORT", "8080"),
		Environment: getEnv("ENVIRONMENT", "development"),
		CORSOrigins: getEnv("CORS_ORIGINS", "*"),

		MongoURI:      getEnv("MONGO_URI", "mongodb://localhost:27017"),
		MongoDatabase: getEnv("MONGO_DATABASE", "pqauth"),

		RedisURI: getEnv("REDIS_URI", "redis://localhost:6379"),

		Issuer:                      getEnv("ISSUER", "http://localhost:8080"),
		AccessTokenDuration:         getDuration("ACCESS_TOKEN_DURATION", time.Hour),
		RefreshTokenDuration:        getDuration("REFRESH_TOKEN_DURATION", 30*24*time.Hour),
		AuthCodeDuration:            getDuration("AUTH_CODE_DURATION", 10*time.Minute),
		RequirePKCE:                 getBool("REQUIRE_PKCE", true),
		AllowPublicClients:          getBool("ALLOW_PUBLIC_CLIENTS", true),
		AllowedCodeChallengeMethods: getStringSlice("ALLOWED_CODE_CHALLENGE_METHODS", []string{"S256"}),
		Audience:                    getStringSlice("AUDIENCE", []string{"http://localhost:8080"}),

		JWTAlgorithm:        getEnv("JWT_ALGORITHM", "ML-DSA-65"),
		JWTSigningKeyPath:   getEnv("JWT_SIGNING_KEY_PATH", "./keys/signing_key.pem"),
		JWTVerifyingKeyPath: getEnv("JWT_VERIFYING_KEY_PATH", "./keys/verifying_key.pem"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getBool(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		return value == "true" || value == "1"
	}
	return defaultValue
}

func getDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if duration, err := time.ParseDuration(value); err == nil {
			return duration
		}
	}
	return defaultValue
}

func getStringSlice(key string, defaultValue []string) []string {
	if value := os.Getenv(key); value != "" {
		return strings.Split(value, ",")
	}
	return defaultValue
}
