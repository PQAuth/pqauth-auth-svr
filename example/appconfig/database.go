package appconfig

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/example/types"
	"github.com/PQAuth/pqauth-core/jwt"
	"github.com/PQAuth/pqauth-core/oauth/config"
	"github.com/PQAuth/pqauth-core/oauth/services/authorization"
	"github.com/PQAuth/pqauth-core/oauth/services/client"
	"github.com/PQAuth/pqauth-core/oauth/services/token/access"
	"github.com/PQAuth/pqauth-core/oauth/services/token/refresh"
	"github.com/PQAuth/pqauth-core/oauth/services/user"
	"github.com/PQAuth/pqauth-core/utils/storage/cache"
	"github.com/PQAuth/pqauth-core/utils/storage/interfaces"
	"github.com/PQAuth/pqauth-core/utils/storage/persistent"
)

// InitDatabase initializes MongoDB and cache connections
func InitDatabase(cfg *types.Config) (interfaces.IPersistentDB, interfaces.ICacheDB, error) {
	// Initialize MongoDB
	mongoConfig := &persistent.MongoDBConfig{
		URI:            cfg.MongoURI,
		Database:       cfg.MongoDatabase,
		ConnectTimeout: 10 * time.Second,
		PingTimeout:    5 * time.Second,
	}

	db := persistent.NewMongoDB(mongoConfig)
	if err := db.Connect(); err != nil {
		return nil, nil, fmt.Errorf("failed to connect to MongoDB: %w", err)
	}

	// Initialize in-memory cache
	cacheDB := cache.NewInMemoryCacheDB()
	if err := cacheDB.Connect(); err != nil {
		return nil, nil, fmt.Errorf("failed to initialize cache: %w", err)
	}

	return db, cacheDB, nil
}

// KeyStore represents the JSON structure for stored keys
type KeyStore struct {
	Keys    []KeyEntry `json:"keys"`
	Version string     `json:"version"`
}

// KeyEntry represents a single key with metadata
type KeyEntry struct {
	KeyID      string `json:"key_id"`
	Algorithm  string `json:"algorithm"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	KeySize    int    `json:"key_size"`
	CreatedAt  string `json:"created_at"`
	IsActive   bool   `json:"is_active"`
}

// deserializeKeyPair properly deserializes keys from stored JSON based on algorithm type
func deserializeKeyPair(algorithm string, privKeyBytes, pubKeyBytes []byte, keySize int) (*cryptography.KeyPair, error) {
	var privateKey, publicKey interface{}

	switch {
	case algorithm == cryptography.HS256 || algorithm == cryptography.HS384 || algorithm == cryptography.HS512:
		// HMAC keys are just byte slices - no JSON unmarshaling needed
		privateKey = privKeyBytes
		publicKey = nil

	default:
		// For other algorithms, unmarshal from JSON back to interface{}
		// The keys were JSON-marshaled when stored
		if err := json.Unmarshal(privKeyBytes, &privateKey); err != nil {
			return nil, fmt.Errorf("failed to unmarshal private key: %w", err)
		}

		if len(pubKeyBytes) > 0 {
			if err := json.Unmarshal(pubKeyBytes, &publicKey); err != nil {
				return nil, fmt.Errorf("failed to unmarshal public key: %w", err)
			}
		}
	}

	return &cryptography.KeyPair{
		PrivateKey: privateKey,
		PublicKey:  publicKey,
		Algorithm:  algorithm,
		KeySize:    keySize,
	}, nil
}

// LoadActiveKeysFromStore loads all active keys for the specified algorithm from the keystore file
func LoadActiveKeysFromStore(algorithm string) ([]*cryptography.KeyPair, []string, error) {
	// Read keystore file
	data, err := os.ReadFile("keys/keystore.json")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read keystore file (run 'go run keygen.go generate' first): %w", err)
	}

	var keyStore KeyStore
	if err := json.Unmarshal(data, &keyStore); err != nil {
		return nil, nil, fmt.Errorf("failed to parse keystore: %w", err)
	}

	var keyPairs []*cryptography.KeyPair
	var keyIDs []string

	// Find all active keys for the algorithm
	for _, keyEntry := range keyStore.Keys {
		if keyEntry.Algorithm != algorithm || !keyEntry.IsActive {
			continue
		}

		// Decode base64 keys
		privKeyBytes, err := base64.StdEncoding.DecodeString(keyEntry.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode private key for key %s: %w", keyEntry.KeyID, err)
		}

		var pubKeyBytes []byte
		if keyEntry.PublicKey != "" {
			pubKeyBytes, err = base64.StdEncoding.DecodeString(keyEntry.PublicKey)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to decode public key for key %s: %w", keyEntry.KeyID, err)
			}
		}

		// Deserialize keys based on algorithm type
		keyPair, err := deserializeKeyPair(algorithm, privKeyBytes, pubKeyBytes, keyEntry.KeySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to deserialize key %s: %w", keyEntry.KeyID, err)
		}

		keyPairs = append(keyPairs, keyPair)
		keyIDs = append(keyIDs, keyEntry.KeyID)
	}

	if len(keyPairs) == 0 {
		return nil, nil, fmt.Errorf("no active keys found for algorithm %s in keystore", algorithm)
	}

	return keyPairs, keyIDs, nil
}

// InitOAuth initializes OAuth services directly
func InitOAuth(cfg *types.Config, db interfaces.IPersistentDB, cacheDB interfaces.ICacheDB) (*types.OAuthServices, error) {
	// Initialize cryptography
	hasher := &cryptography.DefaultHasher{}
	cryptoHelper := &cryptography.DefaultCryptoHelper{}

	// Load active JWT signing keys from keystore
	keyPairs, keyIDs, err := LoadActiveKeysFromStore(cfg.JWTAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pairs: %w", err)
	}

	// Use the first active key as the primary signing key
	primaryKeyPair := keyPairs[0]
	primaryKeyID := keyIDs[0]

	// Create JWT helper and signer
	jwtHelper := jwt.NewJWTHelper()
	signingKey := &jwt.SigningKey{
		Key:       primaryKeyPair.PrivateKey,
		Algorithm: cfg.JWTAlgorithm,
	}

	// Create JWKS manager
	// Note: Public keys from JSON-marshaled structs cannot be directly added to JWKS
	// as they are deserialized as map[string]interface{} instead of typed key objects.
	// For now, we skip adding keys to JWKS. JWT verification will work without JWKS
	// as long as the signing key is available. A future improvement would be to use
	// proper key serialization (PEM/DER for classical keys, MarshalBinary for PQ keys).
	jwksManager := jwt.NewJWKSManager()
	// TODO: Implement proper key serialization/deserialization to enable JWKS support
	/*
		for i, keyPair := range keyPairs {
			if err := jwksManager.AddKey(keyIDs[i], cfg.JWTAlgorithm, keyPair.PublicKey); err != nil {
				return nil, fmt.Errorf("failed to add key %s to JWKS: %w", keyIDs[i], err)
			}
		}
	*/

	fmt.Printf("Loaded %d active key(s) for algorithm %s (primary key: %s)\n",
		len(keyPairs), cfg.JWTAlgorithm, primaryKeyID) // Create OAuth config
	oauthConfig := &config.OAuthConfig{
		Issuer:                      cfg.Issuer,
		AccessTokenDuration:         cfg.AccessTokenDuration,
		RefreshTokenDuration:        cfg.RefreshTokenDuration,
		AuthCodeDuration:            cfg.AuthCodeDuration,
		RequirePKCE:                 cfg.RequirePKCE,
		AllowPublicClients:          cfg.AllowPublicClients,
		AllowedCodeChallengeMethods: cfg.AllowedCodeChallengeMethods,
		Audience:                    cfg.Audience,
	}

	// Initialize individual services
	clientService := client.NewClientService(db, oauthConfig)
	userService := user.NewUserService(db, hasher)

	pkceConfig := &authorization.PKCEConfig{
		AuthCodeDuration: cfg.AuthCodeDuration,
		AuthCodeLength:   32,
		RequirePKCE:      cfg.RequirePKCE,
		AllowedMethods:   cfg.AllowedCodeChallengeMethods,
	}
	pkceService := authorization.NewPKCEService(db, cacheDB, hasher, cryptoHelper, pkceConfig)

	accessConfig := &access.AccessTokenConfig{
		TokenDuration: cfg.AccessTokenDuration,
		Issuer:        cfg.Issuer,
		Audience:      cfg.Audience,
	}
	accessTokenService := access.NewAccessTokenService(db, cacheDB, jwtHelper, accessConfig)

	refreshConfig := &refresh.RefreshTokenConfig{
		TokenDuration:     cfg.RefreshTokenDuration,
		RotateOnUse:       true,
		RevokeOldToken:    true,
		RevokeTokenFamily: true,
		TokenIDLength:     32,
	}
	refreshTokenService := refresh.NewRefreshTokenService(db, cacheDB, cryptoHelper, refreshConfig)

	return &types.OAuthServices{
		Client:       clientService,
		User:         userService,
		PKCE:         pkceService,
		AccessToken:  accessTokenService,
		RefreshToken: refreshTokenService,
		JWTHelper:    jwtHelper,
		JWKS:         jwksManager,
		SigningKey:   signingKey,
		Config:       oauthConfig,
		Hasher:       hasher,
		Crypto:       cryptoHelper,
		DB:           db,
		Cache:        cacheDB,
	}, nil
}
