package auth

import (
	"fmt"
	"net/url"

	"github.com/PQAuth/pqauth-core/example/types"
	"github.com/PQAuth/pqauth-core/models"

	"github.com/gofiber/fiber/v2"
)

// HandleLoginPage displays the login page
func HandleLoginPage() fiber.Handler {
	return func(c *fiber.Ctx) error {
		clientID := c.Query("client_id")
		redirectURI := c.Query("redirect_uri")
		scope := c.Query("scope")
		state := c.Query("state")
		codeChallenge := c.Query("code_challenge")
		codeChallengeMethod := c.Query("code_challenge_method")

		html := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <title>Login - PQAuth OAuth 2.0</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 500px;
            margin: 50px auto;
            padding: 20px;
        }
        .login-form {
            border: 1px solid #ddd;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h2 { color: #333; }
        input {
            width: 100%%;
            padding: 10px;
            margin: 10px 0;
            border: 1px solid #ddd;
            border-radius: 4px;
            box-sizing: border-box;
        }
        button {
            width: 100%%;
            padding: 12px;
            background-color: #007bff;
            color: white;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 16px;
        }
        button:hover {
            background-color: #0056b3;
        }
        .info {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <div class="login-form">
        <h2>Sign In</h2>
        <div class="info">
            <strong>Client:</strong> %s<br>
            <strong>Scope:</strong> %s
        </div>
        <form method="POST" action="/oauth/login">
            <input type="hidden" name="client_id" value="%s">
            <input type="hidden" name="redirect_uri" value="%s">
            <input type="hidden" name="scope" value="%s">
            <input type="hidden" name="state" value="%s">
            <input type="hidden" name="code_challenge" value="%s">
            <input type="hidden" name="code_challenge_method" value="%s">
            
            <input type="text" name="username" placeholder="admin@example.com" required autofocus>
            <input type="password" name="password" placeholder="Admin123!" required>
            <button type="submit">Sign In</button>
        </form>
    </div>
</body>
</html>
		`, clientID, scope, clientID, redirectURI, scope, state, codeChallenge, codeChallengeMethod)

		c.Type("html")
		return c.SendString(html)
	}
}

// HandleLogin processes the login form
func HandleLogin(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		username := c.FormValue("username")
		password := c.FormValue("password")

		// Authenticate user
		user, err := services.User.AuthenticateUser(username, password)
		if err != nil {
			queryString := string(c.Request().URI().QueryString())
			return c.Status(fiber.StatusUnauthorized).SendString(fmt.Sprintf(`
				<html><body>
				<h2>Login Failed</h2>
				<p>Invalid username or password</p>
				<a href="/oauth/login?%s">Try Again</a>
				</body></html>
			`, queryString))
		}

		// Redirect to consent page
		consentURL := fmt.Sprintf("/oauth/consent?client_id=%s&redirect_uri=%s&scope=%s&state=%s&code_challenge=%s&code_challenge_method=%s&user_id=%s",
			c.FormValue("client_id"),
			c.FormValue("redirect_uri"),
			c.FormValue("scope"),
			c.FormValue("state"),
			c.FormValue("code_challenge"),
			c.FormValue("code_challenge_method"),
			user.ID,
		)

		return c.Redirect(consentURL)
	}
}

// HandleConsentPage displays the consent page
func HandleConsentPage() fiber.Handler {
	return func(c *fiber.Ctx) error {
		clientID := c.Query("client_id")
		redirectURI := c.Query("redirect_uri")
		scope := c.Query("scope")
		state := c.Query("state")
		codeChallenge := c.Query("code_challenge")
		codeChallengeMethod := c.Query("code_challenge_method")
		userID := c.Query("user_id")

		html := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <title>Authorization - PQAuth OAuth 2.0</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 500px;
            margin: 50px auto;
            padding: 20px;
        }
        .consent-form {
            border: 1px solid #ddd;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h2 { color: #333; }
        .info {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
        }
        .permissions {
            background: #fff;
            border: 1px solid #ddd;
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
        }
        .permissions li {
            margin: 10px 0;
        }
        button {
            width: 48%%;
            padding: 12px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 16px;
            margin: 5px 1%%;
        }
        .allow {
            background-color: #28a745;
            color: white;
        }
        .allow:hover {
            background-color: #218838;
        }
        .deny {
            background-color: #dc3545;
            color: white;
        }
        .deny:hover {
            background-color: #c82333;
        }
    </style>
</head>
<body>
    <div class="consent-form">
        <h2>Authorization Request</h2>
        <div class="info">
            <strong>%s</strong> is requesting access to your account
        </div>
        <div class="permissions">
            <h3>Requested Permissions:</h3>
            <ul>
                <li>%s</li>
            </ul>
        </div>
        <form method="POST" action="/oauth/authorize">
            <input type="hidden" name="client_id" value="%s">
            <input type="hidden" name="response_type" value="code">
            <input type="hidden" name="redirect_uri" value="%s">
            <input type="hidden" name="scope" value="%s">
            <input type="hidden" name="state" value="%s">
            <input type="hidden" name="code_challenge" value="%s">
            <input type="hidden" name="code_challenge_method" value="%s">
            <input type="hidden" name="user_id" value="%s">
            
            <button type="submit" class="allow" name="action" value="allow">Allow</button>
            <button type="submit" class="deny" name="action" value="deny">Deny</button>
        </form>
    </div>
</body>
</html>
		`, clientID, scope, clientID, redirectURI, scope, state, codeChallenge, codeChallengeMethod, userID)

		c.Type("html")
		return c.SendString(html)
	}
}

// HandleConsent processes the consent form
func HandleConsent(services *types.OAuthServices) fiber.Handler {
	return func(c *fiber.Ctx) error {
		action := c.FormValue("action")
		clientID := c.FormValue("client_id")
		redirectURI := c.FormValue("redirect_uri")
		scope := c.FormValue("scope")
		state := c.FormValue("state")
		codeChallenge := c.FormValue("code_challenge")
		codeChallengeMethod := c.FormValue("code_challenge_method")

		if action == "deny" {
			return redirectError(c, redirectURI, state, "access_denied", "User denied the request")
		}

		// User granted consent - create authorization code
		userID := c.FormValue("user_id") // From session in production

		params := &models.AuthorizationCodeRequestParams{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			Scope:               scope,
			State:               state,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
		}

		codeRequest, err := services.PKCE.GenerateAuthorizationCode(params, userID)
		if err != nil {
			return redirectError(c, redirectURI, state, "server_error", "Failed to generate authorization code")
		}

		// Redirect back with code
		redirectURL := fmt.Sprintf("%s?code=%s", redirectURI, url.QueryEscape(codeRequest.AuthCode))
		if state != "" {
			redirectURL += "&state=" + url.QueryEscape(state)
		}

		return c.Redirect(redirectURL)
	}
}

// redirectError redirects to the redirect URI with an error
func redirectError(c *fiber.Ctx, redirectURI, state, errorCode, description string) error {
	redirectURL := fmt.Sprintf("%s?error=%s&error_description=%s",
		redirectURI,
		url.QueryEscape(errorCode),
		url.QueryEscape(description),
	)
	if state != "" {
		redirectURL += "&state=" + url.QueryEscape(state)
	}
	return c.Redirect(redirectURL)
}
