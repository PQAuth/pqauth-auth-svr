# PQAuth OAuth 2.0 Example Server

A complete OAuth 2.0 Authorization Server implementation using Go Fiber and PQAuth with post-quantum cryptography support.

## Features

-   ✅ **OAuth 2.0 Authorization Code Flow with PKCE** (RFC 6749, 7636)
-   ✅ **Token Introspection** (RFC 7662)
-   ✅ **Token Revocation** (RFC 7009)
-   ✅ **JWKS Endpoint** (RFC 7517)
-   ✅ **OAuth Metadata** (RFC 8414)
-   ✅ **Post-Quantum Cryptography** (ML-DSA, SPHINCS+)
-   ✅ **MongoDB Integration** for persistent storage
-   ✅ **In-Memory Cache** for session management
-   ✅ **Protected Resources** with JWT validation

## Prerequisites

-   Go 1.21+
-   MongoDB (or use Docker)

## Quick Start

### 1. Install Dependencies

```bash
cd example
go mod download
```

### 2. Start MongoDB (using Docker)

```bash
docker run -d -p 27017:27017 --name mongodb mongo:latest
```

### 3. Run the Server

```bash
go run .
```

The server will start on `http://localhost:8080`

## API Endpoints

### OAuth 2.0 Authorization Server

-   `GET /oauth/authorize` - Authorization endpoint
-   `POST /oauth/token` - Token endpoint
-   `POST /oauth/introspect` - Token introspection
-   `POST /oauth/revoke` - Token revocation
-   `GET /oauth/.well-known/jwks.json` - JWKS endpoint
-   `GET /.well-known/oauth-authorization-server` - OAuth metadata

### Authentication UI

-   `GET /oauth/login` - Login page
-   `POST /oauth/login` - Login form submission
-   `GET /oauth/consent` - User consent page
-   `POST /oauth/consent` - Consent form submission

### Client Management

-   `POST /api/clients` - Create a new OAuth client
-   `GET /api/clients/:clientId` - Get client information

### User Management

-   `POST /api/users` - Create a new user
-   `GET /api/users/:userId` - Get user information

### Protected Resources

-   `GET /api/profile` - Get user profile (requires authentication)
-   `GET /api/protected` - Example protected endpoint

## Usage Examples

### 1. Create an OAuth Client

```bash
curl -X POST http://localhost:8080/api/clients \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Application",
    "redirect_uris": ["http://localhost:3000/callback"],
    "type": "confidential"
  }'
```

Response:

```json
{
    "client_id": "generated_client_id",
    "client_secret": "generated_client_secret",
    "name": "My Application",
    "type": "confidential",
    "redirect_uris": ["http://localhost:3000/callback"]
}
```

### 2. Create a User

```bash
curl -X POST http://localhost:8080/api/users \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "email": "test@example.com",
    "password": "securepassword123"
  }'
```

### 3. Authorization Code Flow with PKCE

#### Step 1: Generate PKCE parameters

```bash
# Generate code verifier
CODE_VERIFIER=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-43)

# Generate code challenge
CODE_CHALLENGE=$(echo -n $CODE_VERIFIER | openssl dgst -sha256 -binary | base64 | tr -d "=+/" | tr "/+" "_-")
```

#### Step 2: Start authorization flow

Navigate to:

```
http://localhost:8080/oauth/authorize?client_id=YOUR_CLIENT_ID&redirect_uri=http://localhost:3000/callback&response_type=code&scope=openid%20profile&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256&state=random_state
```

#### Step 3: Exchange code for tokens

```bash
curl -X POST http://localhost:8080/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=http://localhost:3000/callback" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "code_verifier=$CODE_VERIFIER"
```

Response:

```json
{
    "access_token": "eyJhbGc...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": "refresh_token_value",
    "scope": "openid profile"
}
```

### 4. Access Protected Resources

```bash
curl http://localhost:8080/api/profile \
  -H "Authorization: Bearer ACCESS_TOKEN"
```

### 5. Refresh Access Token

```bash
curl -X POST http://localhost:8080/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=REFRESH_TOKEN" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET"
```

### 6. Token Introspection

```bash
curl -X POST http://localhost:8080/oauth/introspect \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=ACCESS_TOKEN"
```

### 7. Token Revocation

```bash
curl -X POST http://localhost:8080/oauth/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=ACCESS_TOKEN" \
  -d "token_type_hint=access_token"
```

## Configuration

Edit the `.env` file to customize:

-   **Server**: Port, environment, CORS settings
-   **Database**: MongoDB URI and database name
-   **OAuth**: Token durations, PKCE requirements, allowed algorithms
-   **JWT**: Signing algorithm (ML-DSA-65, ML-DSA-87, SPHINCS+, etc.)

## Post-Quantum Algorithms

Supported JWT signing algorithms:

-   `ML-DSA-44` - FIPS 204 Module-Lattice Digital Signature (Security Level 2)
-   `ML-DSA-65` - FIPS 204 Module-Lattice Digital Signature (Security Level 3) **[Default]**
-   `ML-DSA-87` - FIPS 204 Module-Lattice Digital Signature (Security Level 5)
-   `SLH-DSA-SHA2-128s` - FIPS 205 Stateless Hash-Based Signatures
-   `SLH-DSA-SHA2-192s` - FIPS 205 Stateless Hash-Based Signatures
-   `SLH-DSA-SHA2-256s` - FIPS 205 Stateless Hash-Based Signatures

## Project Structure

```
example/
├── main.go                 # Application entry point
├── appconfig.go              # Configuration management
├── database.go            # Database and OAuth initialization
├── routes.go              # Route definitions
├── handlers_oauth.go      # OAuth endpoints
├── handlers_auth.go       # Login/consent pages
├── handlers_protected.go  # Protected resources
├── handlers_admin.go      # Client/user management
└── .env                   # Environment configuration
```

## Security Notes

This is a **demo/example** server. For production use:

-   Implement proper session management
-   Add rate limiting
-   Use HTTPS/TLS
-   Implement proper key storage and rotation
-   Add comprehensive logging and monitoring
-   Implement CSRF protection
-   Add input validation and sanitization
-   Use secure password hashing (already implemented with post-quantum resistant hashing)
