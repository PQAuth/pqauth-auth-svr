package auth

import (
	"fmt"

	"github.com/gofiber/fiber/v2"
)

// HandleSetupPage displays a page to initialize OAuth flow with setup defaults
func HandleSetupPage() fiber.Handler {
	return func(c *fiber.Ctx) error {
		html := `
<!DOCTYPE html>
<html>
<head>
    <title>OAuth Setup - PQAuth OAuth 2.0</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 2px solid #007bff;
            padding-bottom: 10px;
        }
        h2 {
            color: #555;
            margin-top: 30px;
        }
        .section {
            margin: 20px 0;
            padding: 20px;
            background: #f8f9fa;
            border-radius: 4px;
            border-left: 4px solid #007bff;
        }
        .client-card {
            background: white;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
            border: 1px solid #ddd;
        }
        .client-card h3 {
            margin-top: 0;
            color: #007bff;
        }
        .field {
            margin: 10px 0;
        }
        .field label {
            display: inline-block;
            width: 150px;
            font-weight: bold;
            color: #555;
        }
        .field select, .field input {
            width: 400px;
            padding: 8px;
            border: 1px solid #ddd;
            border-radius: 4px;
        }
        button {
            padding: 12px 30px;
            background-color: #007bff;
            color: white;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 16px;
            margin-top: 20px;
        }
        button:hover {
            background-color: #0056b3;
        }
        .info-box {
            background: #e7f3ff;
            padding: 15px;
            border-radius: 4px;
            margin: 20px 0;
            border-left: 4px solid #007bff;
        }
        .credentials {
            background: #fff3cd;
            padding: 15px;
            border-radius: 4px;
            margin: 20px 0;
            border-left: 4px solid #ffc107;
        }
        .credentials code {
            background: #fff;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: monospace;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1> OAuth 2.0 Flow Initializer</h1>
        
        <div class="info-box">
            <strong>ℹ️ About:</strong> This page helps you quickly start an OAuth 2.0 authorization flow using the default clients created by setup.go.
        </div>

        <div class="credentials">
            <strong> Test Credentials:</strong><br>
            Username: <code>admin@example.com</code><br>
            Password: <code>Admin123!</code>
        </div>

        <h2>Select OAuth Client</h2>
        
        <form id="oauthForm" action="/oauth/authorize" method="GET">
            <div class="client-card">
                <input type="radio" name="client_preset" value="web" id="client_web" checked onchange="updateForm('web')">
                <label for="client_web">
                    <h3> Web Application</h3>
                </label>
                <p><strong>Type:</strong> Confidential (requires client secret)</p>
                <p><strong>Use Case:</strong> Server-side web applications</p>
            </div>

            <div class="client-card">
                <input type="radio" name="client_preset" value="mobile" id="client_mobile" onchange="updateForm('mobile')">
                <label for="client_mobile">
                    <h3> Mobile Application</h3>
                </label>
                <p><strong>Type:</strong> Public (uses PKCE)</p>
                <p><strong>Use Case:</strong> Native mobile apps (iOS/Android)</p>
            </div>

            <div class="client-card">
                <input type="radio" name="client_preset" value="spa" id="client_spa" onchange="updateForm('spa')">
                <label for="client_spa">
                    <h3> Single Page Application</h3>
                </label>
                <p><strong>Type:</strong> Public (uses PKCE)</p>
                <p><strong>Use Case:</strong> Browser-based SPAs (React/Vue/Angular)</p>
            </div>

            <h2>OAuth Parameters</h2>
            <div class="section">
                <div class="field">
                    <label for="client_id">Client ID:</label>
                    <input type="text" name="client_id" id="client_id" value="web-app-client-001" readonly>
                </div>

                <div class="field">
                    <label for="redirect_uri">Redirect URI:</label>
                    <select name="redirect_uri" id="redirect_uri">
                        <option value="http://localhost:3000/callback">http://localhost:3000/callback</option>
                        <option value="http://localhost:3000/auth/callback">http://localhost:3000/auth/callback</option>
                    </select>
                </div>

                <div class="field">
                    <label for="response_type">Response Type:</label>
                    <input type="text" name="response_type" id="response_type" value="code" readonly>
                </div>

                <div class="field">
                    <label for="scope">Scope:</label>
                    <input type="text" name="scope" id="scope" value="openid profile email" placeholder="openid profile email">
                </div>

                <div class="field">
                    <label for="state">State:</label>
                    <input type="text" name="state" id="state" value="" placeholder="random-state-string">
                </div>

                <div id="pkce_section">
                    <div class="field">
                        <label for="code_challenge">Code Challenge:</label>
                        <input type="text" name="code_challenge" id="code_challenge" value="">
                    </div>

                    <div class="field">
                        <label for="code_challenge_method">Challenge Method:</label>
                        <select name="code_challenge_method" id="code_challenge_method">
                            <option value="S256">S256 (SHA-256)</option>
                            <option value="plain">plain</option>
                        </select>
                    </div>
                </div>
            </div>

            <button type="button" onclick="generatePKCE()"> Generate PKCE Challenge</button>
            <button type="button" onclick="generateState()"> Generate State</button>
            <button type="submit"> Start OAuth Flow</button>
        </form>
    </div>

    <script>
        const presets = {
            web: {
                client_id: 'web-app-client-001',
                redirect_uris: [
                    'http://localhost:3000/callback',
                    'http://localhost:3000/auth/callback'
                ]
            },
            mobile: {
                client_id: 'mobile-app-client-001',
                redirect_uris: [
                    'myapp://callback',
                    'http://localhost:8080/mobile/callback'
                ]
            },
            spa: {
                client_id: 'spa-app-client-001',
                redirect_uris: [
                    'http://localhost:5173/callback',
                    'http://localhost:4200/callback'
                ]
            }
        };

        function updateForm(clientType) {
            const preset = presets[clientType];
            document.getElementById('client_id').value = preset.client_id;
            
            const redirectSelect = document.getElementById('redirect_uri');
            redirectSelect.innerHTML = '';
            preset.redirect_uris.forEach(uri => {
                const option = document.createElement('option');
                option.value = uri;
                option.textContent = uri;
                redirectSelect.appendChild(option);
            });
        }

        function generateRandomString(length) {
            const charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
            let result = '';
            const randomValues = new Uint8Array(length);
            crypto.getRandomValues(randomValues);
            for (let i = 0; i < length; i++) {
                result += charset[randomValues[i] % charset.length];
            }
            return result;
        }

        async function sha256(plain) {
            const encoder = new TextEncoder();
            const data = encoder.encode(plain);
            const hash = await crypto.subtle.digest('SHA-256', data);
            return btoa(String.fromCharCode(...new Uint8Array(hash)))
                .replace(/\+/g, '-')
                .replace(/\//g, '_')
                .replace(/=+$/, '');
        }

        async function generatePKCE() {
            const verifier = generateRandomString(43);
            const challenge = await sha256(verifier);
            
            document.getElementById('code_challenge').value = challenge;
            document.getElementById('code_challenge_method').value = 'S256';
            
            // Store verifier in session storage for later use
            sessionStorage.setItem('code_verifier', verifier);
            
            // alert('✅ PKCE challenge generated!\n\nCode Verifier (saved in sessionStorage):\n' + verifier + '\n\nCode Challenge:\n' + challenge);
        }

        function generateState() {
            const state = generateRandomString(32);
            document.getElementById('state').value = state;
            // alert('✅ State generated: ' + state);
        }

        // Initialize form
        updateForm('web');
        generateState();
		generatePKCE();
    </script>
</body>
</html>
`

		c.Type("html")
		return c.SendString(html)
	}
}

// HandleSetupInitiate processes the form and redirects to OAuth authorize
func HandleSetupInitiate() fiber.Handler {
	return func(c *fiber.Ctx) error {
		clientID := c.FormValue("client_id")
		redirectURI := c.FormValue("redirect_uri")
		scope := c.FormValue("scope")
		state := c.FormValue("state")
		codeChallenge := c.FormValue("code_challenge")
		codeChallengeMethod := c.FormValue("code_challenge_method")

		// Build authorization URL
		authURL := fmt.Sprintf("/oauth/authorize?client_id=%s&redirect_uri=%s&response_type=code&scope=%s&state=%s",
			clientID, redirectURI, scope, state)

		if codeChallenge != "" {
			authURL += fmt.Sprintf("&code_challenge=%s&code_challenge_method=%s", codeChallenge, codeChallengeMethod)
		}

		return c.Redirect(authURL)
	}
}
