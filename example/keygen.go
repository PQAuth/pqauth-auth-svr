package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/PQAuth/pqauth-core/cryptography"

	"github.com/google/uuid"
)

// KeyStore holds all generated keys for different algorithms
type KeyStore struct {
	Keys    []KeyEntry `json:"keys"`
	Version string     `json:"version"`
}

// KeyEntry represents a single key with metadata
type KeyEntry struct {
	KeyID      string `json:"key_id"`      // UUID for the key
	Algorithm  string `json:"algorithm"`   // Algorithm name
	PrivateKey string `json:"private_key"` // Base64 encoded
	PublicKey  string `json:"public_key"`  // Base64 encoded (empty for HMAC)
	KeySize    int    `json:"key_size"`    // Key size in bits
	CreatedAt  string `json:"created_at"`  // ISO 8601 timestamp
	IsActive   bool   `json:"is_active"`   // Whether this key is currently active
}

const (
	keyStoreFile    = "keys/keystore.json"
	keyStoreVersion = "1.0"
)

// GenerateAllKeys generates keys for all supported JWT algorithms
// count parameter specifies how many keys to generate per algorithm
func GenerateAllKeys(count int) (*KeyStore, error) {
	if count < 1 {
		count = 1
	}

	keyGen := &cryptography.DefaultKeyGenerationUtil{}
	keyStore := &KeyStore{
		Keys:    make([]KeyEntry, 0),
		Version: keyStoreVersion,
	}

	// List of all supported algorithms
	algorithms := []string{
		// HMAC algorithms
		cryptography.HS256,
		cryptography.HS384,
		cryptography.HS512,

		// RSA algorithms
		cryptography.RS256,
		cryptography.RS384,
		cryptography.RS512,

		// ECDSA algorithms
		cryptography.ES256,
		cryptography.ES384,
		cryptography.ES512,

		// RSA-PSS algorithms
		cryptography.PS256,
		cryptography.PS384,
		cryptography.PS512,

		// EdDSA
		cryptography.EdDSA,

		// ML-DSA (Dilithium) - Post-Quantum
		cryptography.MLDSA44,
		cryptography.MLDSA65,
		cryptography.MLDSA87,

		// SPHINCS+ (SLH-DSA) - Post-Quantum SHA2 variants
		cryptography.SPHINCS_SHA256_128F,
		cryptography.SPHINCS_SHA256_128S,
		cryptography.SPHINCS_SHA256_192F,
		cryptography.SPHINCS_SHA256_192S,
		cryptography.SPHINCS_SHA256_256F,
		cryptography.SPHINCS_SHA256_256S,

		// SPHINCS+ (SLH-DSA) - Post-Quantum SHAKE variants
		cryptography.SPHINCS_SHAKE256_128F,
		cryptography.SPHINCS_SHAKE256_128S,
		cryptography.SPHINCS_SHAKE256_192F,
		cryptography.SPHINCS_SHAKE256_192S,
		cryptography.SPHINCS_SHAKE256_256F,
		cryptography.SPHINCS_SHAKE256_256S,

		// Falcon - Post-Quantum
		cryptography.FALCON_512_COMPRESSED,
		cryptography.FALCON_512_PADDED,
		cryptography.FALCON_1024_COMPRESSED,
		cryptography.FALCON_1024_PADDED,
	}

	fmt.Printf("Generating %d key(s) for all supported algorithms...\n", count)
	fmt.Println("This may take a few minutes for post-quantum algorithms...")
	fmt.Println()

	for _, alg := range algorithms {
		fmt.Printf("Generating %d key(s) for %s...\n", count, alg)

		var lastKeySize int
		for i := 0; i < count; i++ {
			keyPair, err := keyGen.GenerateKeyPair(alg)
			if err != nil {
				return nil, fmt.Errorf("failed to generate key pair for %s: %w", alg, err)
			}

			// Serialize keys based on algorithm type
			privKeyBytes, pubKeyBytes, err := serializeKeyPair(alg, keyPair)
			if err != nil {
				return nil, fmt.Errorf("failed to serialize key pair for %s: %w", alg, err)
			}

			keyEntry := KeyEntry{
				KeyID:      uuid.New().String(),
				Algorithm:  alg,
				PrivateKey: base64.StdEncoding.EncodeToString(privKeyBytes),
				PublicKey:  base64.StdEncoding.EncodeToString(pubKeyBytes),
				KeySize:    keyPair.KeySize,
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
				IsActive:   i == 0, // First key is active by default
			}

			keyStore.Keys = append(keyStore.Keys, keyEntry)
			lastKeySize = keyPair.KeySize
		}

		fmt.Printf("  ✓ Generated %d key(s) for %s (Key size: %d bits)\n", count, alg, lastKeySize)
	}

	fmt.Println()
	fmt.Printf("Key generation complete! Total keys: %d\n", len(keyStore.Keys))
	return keyStore, nil
}

// serializeKeyPair converts key pair to byte slices based on algorithm type
func serializeKeyPair(algorithm string, keyPair *cryptography.KeyPair) (privKey, pubKey []byte, err error) {
	// For most algorithms, we can use encoding/gob or manual byte conversion
	// For simplicity, we'll store raw bytes for post-quantum algorithms
	// and use standard library for classical algorithms

	switch {
	case algorithm == cryptography.HS256 || algorithm == cryptography.HS384 || algorithm == cryptography.HS512:
		// HMAC keys are just byte slices
		privKey = keyPair.PrivateKey.([]byte)
		return privKey, nil, nil

	default:
		// For other algorithms, we'll use json encoding of the raw key data
		// This is a simplified approach - in production, use proper key serialization
		privBytes, err := json.Marshal(keyPair.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
		}

		var pubBytes []byte
		if keyPair.PublicKey != nil {
			pubBytes, err = json.Marshal(keyPair.PublicKey)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to marshal public key: %w", err)
			}
		}

		return privBytes, pubBytes, nil
	}
}

// SaveKeyStore saves the key store to a JSON file
func SaveKeyStore(keyStore *KeyStore, filename string) error {
	// Create keys directory if it doesn't exist
	if err := os.MkdirAll("keys", 0755); err != nil {
		return fmt.Errorf("failed to create keys directory: %w", err)
	}

	data, err := json.MarshalIndent(keyStore, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal key store: %w", err)
	}

	if err := os.WriteFile(filename, data, 0600); err != nil {
		return fmt.Errorf("failed to write key store file: %w", err)
	}

	return nil
}

// LoadKeyStore loads the key store from a JSON file
func LoadKeyStore(filename string) (*KeyStore, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read key store file: %w", err)
	}

	var keyStore KeyStore
	if err := json.Unmarshal(data, &keyStore); err != nil {
		return nil, fmt.Errorf("failed to unmarshal key store: %w", err)
	}

	return &keyStore, nil
}

// GetKeyPair retrieves and deserializes a key pair by key ID
func (ks *KeyStore) GetKeyPair(keyID string) (*cryptography.KeyPair, error) {
	var keyEntry *KeyEntry
	for i := range ks.Keys {
		if ks.Keys[i].KeyID == keyID {
			keyEntry = &ks.Keys[i]
			break
		}
	}

	if keyEntry == nil {
		return nil, fmt.Errorf("no key found with ID: %s", keyID)
	}

	// Decode base64 keys
	privKeyBytes, err := base64.StdEncoding.DecodeString(keyEntry.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %w", err)
	}

	var pubKeyBytes []byte
	if keyEntry.PublicKey != "" {
		pubKeyBytes, err = base64.StdEncoding.DecodeString(keyEntry.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decode public key: %w", err)
		}
	}

	// Deserialize keys based on algorithm type
	var privateKey, publicKey interface{}

	switch {
	case keyEntry.Algorithm == cryptography.HS256 || keyEntry.Algorithm == cryptography.HS384 || keyEntry.Algorithm == cryptography.HS512:
		// HMAC keys are just byte slices
		privateKey = privKeyBytes

	default:
		// For other algorithms, unmarshal from JSON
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
		Algorithm:  keyEntry.Algorithm,
		KeySize:    keyEntry.KeySize,
	}, nil
}

// GetActiveKeys returns all active key pairs for a given algorithm
func (ks *KeyStore) GetActiveKeys(algorithm string) ([]*cryptography.KeyPair, error) {
	var keyPairs []*cryptography.KeyPair

	for i := range ks.Keys {
		if ks.Keys[i].Algorithm == algorithm && ks.Keys[i].IsActive {
			kp, err := ks.GetKeyPair(ks.Keys[i].KeyID)
			if err != nil {
				return nil, fmt.Errorf("failed to load key %s: %w", ks.Keys[i].KeyID, err)
			}
			keyPairs = append(keyPairs, kp)
		}
	}

	if len(keyPairs) == 0 {
		return nil, fmt.Errorf("no active keys found for algorithm: %s", algorithm)
	}

	return keyPairs, nil
}

// GetKeysByAlgorithm returns all keys (active and inactive) for a given algorithm
func (ks *KeyStore) GetKeysByAlgorithm(algorithm string) []KeyEntry {
	var keys []KeyEntry
	for _, key := range ks.Keys {
		if key.Algorithm == algorithm {
			keys = append(keys, key)
		}
	}
	return keys
}

// ActivateKey marks a key as active
func (ks *KeyStore) ActivateKey(keyID string) error {
	for i := range ks.Keys {
		if ks.Keys[i].KeyID == keyID {
			ks.Keys[i].IsActive = true
			return nil
		}
	}
	return fmt.Errorf("key not found: %s", keyID)
}

// DeactivateKey marks a key as inactive
func (ks *KeyStore) DeactivateKey(keyID string) error {
	for i := range ks.Keys {
		if ks.Keys[i].KeyID == keyID {
			ks.Keys[i].IsActive = false
			return nil
		}
	}
	return fmt.Errorf("key not found: %s", keyID)
}

// ListAlgorithms returns a list of all unique algorithms with generated keys
func (ks *KeyStore) ListAlgorithms() []string {
	algorithmSet := make(map[string]bool)
	for _, key := range ks.Keys {
		algorithmSet[key.Algorithm] = true
	}

	algorithms := make([]string, 0, len(algorithmSet))
	for alg := range algorithmSet {
		algorithms = append(algorithms, alg)
	}
	return algorithms
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Key Management Utility for PQAuth")
		fmt.Println()
		fmt.Println("Usage:")
		fmt.Println("  go run keygen.go generate [count]            - Generate keys for all algorithms (default: 1 key per algorithm)")
		fmt.Println("  go run keygen.go list                        - List all generated keys")
		fmt.Println("  go run keygen.go list-keys <algorithm>       - List all keys for a specific algorithm")
		fmt.Println("  go run keygen.go get <key-id>                - Get key info by key ID")
		fmt.Println("  go run keygen.go activate <key-id>           - Activate a key")
		fmt.Println("  go run keygen.go deactivate <key-id>         - Deactivate a key")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  go run keygen.go generate")
		fmt.Println("  go run keygen.go generate 3")
		fmt.Println("  go run keygen.go list")
		fmt.Println("  go run keygen.go list-keys ML-DSA-65")
		fmt.Println("  go run keygen.go get <uuid>")
		fmt.Println("  go run keygen.go activate <uuid>")
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "generate":
		// Parse count parameter
		count := 1
		if len(os.Args) > 2 {
			var err error
			_, err = fmt.Sscanf(os.Args[2], "%d", &count)
			if err != nil || count < 1 {
				fmt.Fprintf(os.Stderr, "Invalid count parameter. Using default: 1\n")
				count = 1
			}
		}

		// Generate all keys
		keyStore, err := GenerateAllKeys(count)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error generating keys: %v\n", err)
			os.Exit(1)
		}

		// Save to file
		if err := SaveKeyStore(keyStore, keyStoreFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving key store: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("\n✓ Keys saved to %s\n", keyStoreFile)
		fmt.Printf("✓ Generated %d total keys\n", len(keyStore.Keys))

	case "list":
		// Load existing keys
		keyStore, err := LoadKeyStore(keyStoreFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key store: %v\n", err)
			fmt.Println("Run 'go run keygen.go generate' to create keys first")
			os.Exit(1)
		}

		algorithms := keyStore.ListAlgorithms()
		fmt.Printf("Key Store Version: %s\n", keyStore.Version)
		fmt.Printf("Total Keys: %d\n", len(keyStore.Keys))
		fmt.Printf("Algorithms: %d\n\n", len(algorithms))

		// Count keys per algorithm
		algoCounts := make(map[string]int)
		for _, key := range keyStore.Keys {
			algoCounts[key.Algorithm]++
		}

		// Group algorithms by type
		groups := map[string][]string{
			"HMAC":             {},
			"RSA":              {},
			"ECDSA":            {},
			"RSA-PSS":          {},
			"EdDSA":            {},
			"ML-DSA":           {},
			"SPHINCS+ (SHA2)":  {},
			"SPHINCS+ (SHAKE)": {},
			"Falcon":           {},
		}

		for _, alg := range algorithms {
			count := algoCounts[alg]
			keyInfo := fmt.Sprintf("  %s (%d key%s)", alg, count, func() string {
				if count == 1 {
					return ""
				}
				return "s"
			}())
			switch {
			case alg == "HS256" || alg == "HS384" || alg == "HS512":
				groups["HMAC"] = append(groups["HMAC"], keyInfo)
			case alg == "RS256" || alg == "RS384" || alg == "RS512":
				groups["RSA"] = append(groups["RSA"], keyInfo)
			case alg == "ES256" || alg == "ES384" || alg == "ES512":
				groups["ECDSA"] = append(groups["ECDSA"], keyInfo)
			case alg == "PS256" || alg == "PS384" || alg == "PS512":
				groups["RSA-PSS"] = append(groups["RSA-PSS"], keyInfo)
			case alg == "EdDSA":
				groups["EdDSA"] = append(groups["EdDSA"], keyInfo)
			case alg == "ML-DSA-44" || alg == "ML-DSA-65" || alg == "ML-DSA-87":
				groups["ML-DSA"] = append(groups["ML-DSA"], keyInfo)
			case len(alg) >= 12 && alg[:12] == "SLH-DSA-SHA2":
				groups["SPHINCS+ (SHA2)"] = append(groups["SPHINCS+ (SHA2)"], keyInfo)
			case len(alg) >= 14 && alg[:14] == "SLH-DSA-SHAKE":
				groups["SPHINCS+ (SHAKE)"] = append(groups["SPHINCS+ (SHAKE)"], keyInfo)
			case len(alg) >= 6 && alg[:6] == "Falcon":
				groups["Falcon"] = append(groups["Falcon"], keyInfo)
			}
		}

		// Print grouped algorithms
		order := []string{"HMAC", "RSA", "ECDSA", "RSA-PSS", "EdDSA", "ML-DSA", "SPHINCS+ (SHA2)", "SPHINCS+ (SHAKE)", "Falcon"}
		for _, group := range order {
			if len(groups[group]) > 0 {
				fmt.Printf("%s:\n", group)
				for _, info := range groups[group] {
					fmt.Println(info)
				}
				fmt.Println()
			}
		}

	case "list-keys":
		if len(os.Args) < 3 {
			fmt.Println("Please specify an algorithm")
			fmt.Println("Usage: go run keygen.go list-keys <algorithm>")
			os.Exit(1)
		}

		algorithm := os.Args[2]

		// Load existing keys
		keyStore, err := LoadKeyStore(keyStoreFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key store: %v\n", err)
			fmt.Println("Run 'go run keygen.go generate' to create keys first")
			os.Exit(1)
		}

		// Get keys for algorithm
		keys := keyStore.GetKeysByAlgorithm(algorithm)
		if len(keys) == 0 {
			fmt.Printf("No keys found for algorithm: %s\n", algorithm)
			fmt.Println("\nRun 'go run keygen.go list' to see available algorithms")
			os.Exit(1)
		}

		fmt.Printf("Keys for %s:\n\n", algorithm)
		for i, key := range keys {
			status := "inactive"
			if key.IsActive {
				status = "active"
			}
			fmt.Printf("%d. Key ID: %s\n", i+1, key.KeyID)
			fmt.Printf("   Status: %s\n", status)
			fmt.Printf("   Key Size: %d bits\n", key.KeySize)
			fmt.Printf("   Created: %s\n", key.CreatedAt)
			fmt.Println()
		}

	case "get":
		if len(os.Args) < 3 {
			fmt.Println("Please specify a key ID")
			fmt.Println("Usage: go run keygen.go get <key-id>")
			os.Exit(1)
		}

		keyID := os.Args[2]

		// Load existing keys
		keyStore, err := LoadKeyStore(keyStoreFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key store: %v\n", err)
			fmt.Println("Run 'go run keygen.go generate' to create keys first")
			os.Exit(1)
		}

		// Find key by ID
		var foundKey *KeyEntry
		for i := range keyStore.Keys {
			if keyStore.Keys[i].KeyID == keyID {
				foundKey = &keyStore.Keys[i]
				break
			}
		}

		if foundKey == nil {
			fmt.Printf("No key found with ID: %s\n", keyID)
			os.Exit(1)
		}

		status := "inactive"
		if foundKey.IsActive {
			status = "active"
		}

		fmt.Printf("Key Details:\n\n")
		fmt.Printf("Key ID:     %s\n", foundKey.KeyID)
		fmt.Printf("Algorithm:  %s\n", foundKey.Algorithm)
		fmt.Printf("Status:     %s\n", status)
		fmt.Printf("Key Size:   %d bits\n", foundKey.KeySize)
		fmt.Printf("Created:    %s\n", foundKey.CreatedAt)
		fmt.Printf("Private Key Length: %d bytes (base64 encoded)\n", len(foundKey.PrivateKey))
		if foundKey.PublicKey != "" {
			fmt.Printf("Public Key Length:  %d bytes (base64 encoded)\n", len(foundKey.PublicKey))
		} else {
			fmt.Printf("Public Key: N/A (symmetric algorithm)\n")
		}

	case "activate":
		if len(os.Args) < 3 {
			fmt.Println("Please specify a key ID")
			fmt.Println("Usage: go run keygen.go activate <key-id>")
			os.Exit(1)
		}

		keyID := os.Args[2]

		// Load existing keys
		keyStore, err := LoadKeyStore(keyStoreFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key store: %v\n", err)
			os.Exit(1)
		}

		// Activate key
		if err := keyStore.ActivateKey(keyID); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		// Save updated keystore
		if err := SaveKeyStore(keyStore, keyStoreFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving key store: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✓ Key %s activated successfully\n", keyID)

	case "deactivate":
		if len(os.Args) < 3 {
			fmt.Println("Please specify a key ID")
			fmt.Println("Usage: go run keygen.go deactivate <key-id>")
			os.Exit(1)
		}

		keyID := os.Args[2]

		// Load existing keys
		keyStore, err := LoadKeyStore(keyStoreFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key store: %v\n", err)
			os.Exit(1)
		}

		// Deactivate key
		if err := keyStore.DeactivateKey(keyID); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		// Save updated keystore
		if err := SaveKeyStore(keyStore, keyStoreFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving key store: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✓ Key %s deactivated successfully\n", keyID)

	default:
		fmt.Printf("Unknown command: %s\n", command)
		fmt.Println("Run 'go run keygen.go' for usage information")
		os.Exit(1)
	}
}
