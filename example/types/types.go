package types

import (
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/oauth/config"
	"github.com/PQAuth/pqauth-core/oauth/services/authorization"
	"github.com/PQAuth/pqauth-core/oauth/services/client"
	"github.com/PQAuth/pqauth-core/oauth/services/token/access"
	"github.com/PQAuth/pqauth-core/oauth/services/token/refresh"
	"github.com/PQAuth/pqauth-core/oauth/services/user"
	"github.com/PQAuth/pqauth-core/utils/storage/interfaces"
)

// Config holds all application configuration
type Config struct {
	// Server
	Port        string
	Environment string
	CORSOrigins string

	// MongoDB
	MongoURI      string
	MongoDatabase string

	// Redis (for cache)
	RedisURI string

	// OAuth
	Issuer                      string
	AccessTokenDuration         time.Duration
	RefreshTokenDuration        time.Duration
	AuthCodeDuration            time.Duration
	RequirePKCE                 bool
	AllowPublicClients          bool
	AllowedCodeChallengeMethods []string
	Audience                    []string

	// JWT Signing Keys (can support multiple algorithms)
	JWTAlgorithm        string
	JWTSigningKeyPath   string
	JWTVerifyingKeyPath string
}

// OAuthServices holds all OAuth-related services
type OAuthServices struct {
	Client       client.IClientService
	User         user.IUserService
	PKCE         authorization.IPKCEService
	AccessToken  access.IAccessTokenService
	RefreshToken refresh.IRefreshTokenService
	JWTHelper    jwt.JWTHelper
	JWKS         jwt.JWKSManager
	SigningKey   *jwt.SigningKey
	Config       *config.OAuthConfig
	Hasher       cryptography.Hasher
	Crypto       cryptography.CryptoHelper
	DB           interfaces.IPersistentDB
	Cache        interfaces.ICacheDB
}
