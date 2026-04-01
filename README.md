# pqauth-auth-svr

OAuth 2.0 and OpenID Connect Authorization Server implementation with post-quantum cryptography support. Drop-in server logic — bring your own HTTP framework, database, and cache.

Implements RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 8628 (Device Authorization), RFC 7523 (JWT Bearer), RFC 8693 (Token Exchange), RFC 9126 (PAR), and OpenID Connect Core.

## Features

- **Post-quantum first** — ML-DSA (CRYSTALS-Dilithium), SLH-DSA (SPHINCS+), and Falcon signing out of the box; classical algorithms (RSA, ECDSA, EdDSA, HMAC) as fallback
- **Algorithm negotiation** — three-level priority system (per-request → client registration → server default)
- **PKCE** — mandatory by default; supports `S256`, `SHA256`, `SHA3-256`, `SHA3-512`, `SHAKE256`, `SHA384`, `SHA512`, and `plain`
- **Refresh token security** — rotation, family tracking, and automatic revocation of reused tokens
- **Framework-agnostic** — handler methods return typed results; wire them to any router

## Installation

```bash
go get github.com/PQAuth/pqauth-auth-svr
```

> **Note:** Falcon algorithms require CGO. Your build environment needs `gcc` and `musl-dev` (Alpine) or `build-essential` (Debian/Ubuntu).

## Quick start

```go
package main

import (
    "log"

    "github.com/PQAuth/pqauth-auth-svr/oauth"
    "github.com/PQAuth/pqauth-auth-svr/oauth/config"
    "github.com/PQAuth/pqauth-core/cryptography"
    "github.com/PQAuth/pqauth-core/jwt"
)

func main() {
    // 1. Build configuration
    cfg := config.DefaultOAuthConfig()
    cfg.Issuer   = "https://auth.example.com"
    cfg.Audience = "https://api.example.com"

    // Add a signing key (ML-DSA-65 for post-quantum)
    keyGen := cryptography.NewDefaultKeyGenerationUtil()
    kp, _  := keyGen.GenerateKeyPair(cryptography.ML_DSA_65)
    cfg.AddSigningKey("primary", cryptography.ML_DSA_65, &jwt.SigningKey{
        Key: kp.PrivateKey, Algorithm: cryptography.ML_DSA_65,
    }, true)

    // 2. Wire up storage (implement IPersistentDB / ICacheDB from pqauth-svr-core)
    db    := myMongoDB()   // implements IPersistentDB
    cache := myCache()     // implements ICacheDB

    // 3. Create the handler
    jwtHelper   := jwt.NewJWTHelper()
    jwksManager := jwt.NewJWKSManager()

    handler, err := oauth.NewOAuthHandler(cfg, db, cache, jwtHelper, jwksManager)
    if err != nil {
        log.Fatal(err)
    }

    // 4. Wire endpoints (example using net/http)
    http.HandleFunc("/oauth/authorize",    handler.HandleAuthorize)
    http.HandleFunc("/oauth/token",        handler.TokenEndpoint)
    http.HandleFunc("/oauth/introspect",   handler.IntrospectionEndpoint)
    http.HandleFunc("/oauth/revoke",       handler.RevocationEndpoint)
    http.HandleFunc("/.well-known/jwks.json", handler.JWKSEndpoint)
    http.HandleFunc("/.well-known/oauth-authorization-server", handler.DiscoveryEndpoint)

    log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Supported grant types

| Grant type | RFC | Method |
|---|---|---|
| Authorization Code + PKCE | RFC 6749 §4.1 + RFC 7636 | `HandleAuthorize` + `TokenEndpoint` |
| Client Credentials | RFC 6749 §4.4 | `TokenEndpoint` |
| Refresh Token | RFC 6749 §6 | `TokenEndpoint` |
| Device Authorization | RFC 8628 | `DeviceAuthorizationEndpoint` + `TokenEndpoint` |
| JWT Bearer | RFC 7523 §2.1 | `TokenEndpoint` |
| Token Exchange | RFC 8693 | `TokenEndpoint` |

## Configuration

```go
cfg := config.DefaultOAuthConfig()

// Token lifetimes
cfg.AccessTokenDuration  = 1 * time.Hour
cfg.RefreshTokenDuration = 30 * 24 * time.Hour
cfg.AuthCodeDuration     = 10 * time.Minute

// Issuer / audience
cfg.Issuer   = "https://auth.example.com"
cfg.Audience = "https://api.example.com"

// Algorithm negotiation
cfg.AlgorithmPreferenceOrder = []string{"ML-DSA-65", "ML-DSA-44", "ES256", "RS256"}

// PQ enforcement — reject requests that cannot negotiate a PQ algorithm
cfg.PQCRequired          = false
cfg.StrictAlgNegotiation = false

// PKCE
cfg.RequirePKCE                 = true
cfg.AllowedCodeChallengeMethods = []string{"S256", "SHA3-256", "SHAKE256"}

// Refresh token security
cfg.AllowRefreshToken      = true
cfg.RotateRefreshToken     = true   // issue a new refresh token on each use
cfg.RevokeOldRefreshToken  = true   // revoke the old token (family tracking)

// Device authorization (RFC 8628)
cfg.DeviceCodeDuration  = 5 * time.Minute
cfg.DeviceCodeInterval  = 5 * time.Second
cfg.VerificationURI     = "https://auth.example.com/device"

// JWT Bearer grant (RFC 7523)
cfg.AllowJWTBearerGrant  = true
cfg.JWTBearerAudience    = "https://auth.example.com"
```

### Adding signing keys

```go
// Add a key (keyID, algorithm, signingKey, isDefault)
cfg.AddSigningKey("pq-primary",  cryptography.ML_DSA_65,  &jwt.SigningKey{...}, true)
cfg.AddSigningKey("rsa-fallback", cryptography.RS256,      &jwt.SigningKey{...}, false)
```

### Algorithm negotiation priority

When issuing a token, the server selects the signing algorithm by:

1. Algorithm explicitly requested in the token request (`alg` parameter)
2. Algorithm registered for the client (`token_signing_alg`)
3. Server's `AlgorithmPreferenceOrder`

The negotiated algorithm is returned in the `negotiated_alg` field of the token response.

## Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/oauth/authorize` | `GET` / `POST` | Authorization code flow |
| `/oauth/token` | `POST` | Token endpoint (all grant types) |
| `/oauth/introspect` | `POST` | Token introspection (RFC 7662) |
| `/oauth/revoke` | `POST` | Token revocation (RFC 7009) |
| `/oauth/consent` | `POST` | Consent grant / denial |
| `/oauth/device` | `POST` | Device authorization (RFC 8628) |
| `/oauth/device/validate` | `POST` | Validate user code |
| `/.well-known/jwks.json` | `GET` | JWKS for public key distribution |
| `/.well-known/oauth-authorization-server` | `GET` | RFC 8414 discovery document |
| `/.well-known/openid-configuration` | `GET` | OIDC discovery document |

## PKCE challenge methods

| Method | Hash function | Notes |
|---|---|---|
| `S256` | SHA-256 | RFC 7636 standard; recommended for classical deployments |
| `SHA256` | SHA-256 | Explicit alias |
| `SHA384` | SHA-384 | |
| `SHA512` | SHA-512 | |
| `SHA3-256` | SHA3-256 | Quantum-safe hash |
| `SHA3-512` | SHA3-512 | Quantum-safe hash |
| `SHAKE256` | SHAKE256 | Quantum-safe XOF |
| `plain` | None | Not recommended; verifier used directly |

## Related modules

| Module | Description |
|---|---|
| [`pqauth-core`](https://github.com/PQAuth/pqauth-core) | Cryptographic primitives and JWT utilities |
| [`pqauth-svr-core`](https://github.com/PQAuth/pqauth-svr-core) | Database and cache abstractions |
| [`pqauth-resource-svr`](https://github.com/PQAuth/pqauth-resource-svr) | Resource server token validation |
| [`pqauth-client`](https://github.com/PQAuth/pqauth-client) | OAuth 2.0 client SDK |

## License

MIT
