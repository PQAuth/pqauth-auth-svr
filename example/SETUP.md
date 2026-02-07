# Database Setup Utility

This utility initializes the PQAuth database with default users and OAuth clients for development and testing.

## Usage

### Setup Database

Run the setup script to create default users and OAuth clients:

```bash
cd example
go run setup.go
```

This will create:

### Default User

-   **Username**: `admin@example.com`
-   **Password**: `Admin123!`
-   **User ID**: `admin-user-001`
-   **Role**: admin

### OAuth Clients

#### 1. Web Application Client

-   **Client ID**: `web-app-client-001`
-   **Type**: Confidential (has client secret)
-   **Use Case**: Server-side web applications
-   **Redirect URIs**:
    -   `http://localhost:3000/callback`
    -   `http://localhost:3000/auth/callback`
-   **Client Secret**: Generated and displayed on first run

#### 2. Mobile Application Client

-   **Client ID**: `mobile-app-client-001`
-   **Type**: Public (uses PKCE)
-   **Use Case**: Native mobile applications (iOS/Android)
-   **Redirect URIs**:
    -   `myapp://callback`
    -   `http://localhost:8080/mobile/callback`
-   **Security**: PKCE required (no client secret)

#### 3. Single Page Application Client

-   **Client ID**: `spa-app-client-001`
-   **Type**: Public (uses PKCE)
-   **Use Case**: Browser-based SPAs (React, Vue, Angular)
-   **Redirect URIs**:
    -   `http://localhost:5173/callback` (Vite default)
    -   `http://localhost:4200/callback` (Angular default)
-   **Security**: PKCE required (no client secret)

## Features

-   ✅ **Idempotent**: Safe to run multiple times - checks for existing records
-   ✅ **Automatic Secret Generation**: Generates secure client secrets for confidential clients
-   ✅ **Password Hashing**: Uses bcrypt for password storage
-   ✅ **PKCE Support**: Public clients are configured for PKCE flow
-   ✅ **Clear Output**: Displays created credentials for easy reference

## Example Output

```
=================================================
PQAuth Database Setup Utility
=================================================

✓ Connected to database

✓ Created user 'admin@example.com' (ID: admin-user-001)
  Password: Admin123!

✓ Created client 'Web Application' (ID: web-app-client-001)
  Type: confidential
  Description: Server-side web application with client secret
  Client Secret: [generated-secret-here]
  Redirect URIs: [http://localhost:3000/callback http://localhost:3000/auth/callback]

✓ Created client 'Mobile Application' (ID: mobile-app-client-001)
  Type: public (uses PKCE)
  Description: Mobile app using PKCE for security
  Redirect URIs: [myapp://callback http://localhost:8080/mobile/callback]

✓ Created client 'Single Page Application' (ID: spa-app-client-001)
  Type: public (uses PKCE)
  Description: Browser-based SPA (React/Vue/Angular) using PKCE
  Redirect URIs: [http://localhost:5173/callback http://localhost:4200/callback]

=================================================
Database Setup Complete!
=================================================

Default User Credentials:
  Username: admin@example.com
  Password: Admin123!

OAuth Clients:
  1. Web Application Client
  2. Mobile Application Client
  3. SPA Application Client

Run 'go run setup.go list' to view client details
```

## Security Notes

⚠️ **Important**:

-   The default password `Admin123!` should be changed immediately in production
-   Client secrets are displayed only once - save them securely
-   This utility is intended for development/testing environments only
-   For production, implement proper secret management and rotation

## Testing OAuth Flow

After running the setup, you can test the OAuth flow:

### Web Application (Confidential Client)

```bash
# Authorization Code Flow
curl "http://localhost:8080/oauth/authorize?client_id=web-app-client-001&redirect_uri=http://localhost:3000/callback&response_type=code&scope=openid profile&state=xyz"
```

### Mobile/SPA Application (Public Client with PKCE)

```bash
# Generate code verifier and challenge
CODE_VERIFIER=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-43)
CODE_CHALLENGE=$(echo -n $CODE_VERIFIER | openssl sha256 -binary | base64 | tr -d "=+/" | cut -c1-43)

# Authorization request with PKCE
curl "http://localhost:8080/oauth/authorize?client_id=mobile-app-client-001&redirect_uri=myapp://callback&response_type=code&scope=openid&state=abc&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256"
```

## Resetting Database

To reset the database and recreate all records:

1. Drop the collections in MongoDB:

    ```javascript
    use pqauth-test
    db.users.drop()
    db.clients.drop()
    db.authorization_codes.drop()
    db.tokens.drop()
    ```

2. Run setup again:
    ```bash
    go run setup.go
    ```

## Customization

To modify the default users or clients, edit the `setup.go` file:

-   **User configuration**: See `setupDefaultUser()` function
-   **Client configuration**: See `setupOAuthClients()` function

You can add more clients by extending the `clients` slice in `setupOAuthClients()`.

## Troubleshooting

### "Failed to connect to database"

-   Ensure MongoDB is running
-   Check `MONGO_URI` in `.env` file
-   Verify network connectivity

### "Client already exists"

-   This is normal - the script is idempotent
-   To recreate, delete the existing client from MongoDB first

### "Failed to hash password"

-   Check that cryptography package is properly initialized
-   Ensure all dependencies are installed: `go mod download`
