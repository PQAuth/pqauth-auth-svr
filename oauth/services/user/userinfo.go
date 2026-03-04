package user

import (
	"strings"

	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
)

// IUserInfoService defines the interface for the OpenID Connect UserInfo endpoint (OIDC Core - 5.3).
// Implementations are responsible for mapping application user data into the standard OIDC
// claim set. The mapping logic is intentionally left to the implementer — the SDK provides
// the contract and a default implementation that reads from User.Extra fields.
type IUserInfoService interface {
	// GetUserInfo returns the standard OIDC UserInfo claims for the given user,
	// filtered to only the scopes that were granted in the access token.
	GetUserInfo(user *models.User, grantedScopes []string) (*models.UserInfoResponse, error)
}

// UserInfoService is the default IUserInfoService implementation.
// It maps User.ID → sub, and reads additional OIDC claims from User.Extra
// using the standard claim name conventions.
//
// If your application stores OIDC claims under different keys you should provide
// a custom implementation of IUserInfoService and wire it into OauthHandler.
type UserInfoService struct{}

// NewUserInfoService creates a new UserInfoService.
func NewUserInfoService() *UserInfoService {
	return &UserInfoService{}
}

// GetUserInfo builds an OIDC UserInfoResponse from a User record.
// Only claims within the granted scopes are populated (OIDC Core - 5.4).
func (s *UserInfoService) GetUserInfo(user *models.User, grantedScopes []string) (*models.UserInfoResponse, error) {
	if user == nil {
		return nil, utils.NewInvalidRequestError("user is required")
	}

	scopeSet := make(map[string]struct{}, len(grantedScopes))
	for _, sc := range grantedScopes {
		scopeSet[strings.TrimSpace(sc)] = struct{}{}
	}

	// "sub" is always required (OIDC Core - 5.3)
	resp := &models.UserInfoResponse{
		Subject: user.ID,
	}

	extra := user.Extra // may be nil

	// "profile" scope claims
	if _, ok := scopeSet[models.ScopeProfile]; ok {
		resp.Name = stringFromExtra(extra, "name")
		resp.GivenName = stringFromExtra(extra, "given_name")
		resp.FamilyName = stringFromExtra(extra, "family_name")
		resp.MiddleName = stringFromExtra(extra, "middle_name")
		resp.Nickname = stringFromExtra(extra, "nickname")
		resp.PreferredUsername = func() string {
			if u := stringFromExtra(extra, "preferred_username"); u != "" {
				return u
			}
			return user.Username
		}()
		resp.Profile = stringFromExtra(extra, "profile")
		resp.Picture = stringFromExtra(extra, "picture")
		resp.Website = stringFromExtra(extra, "website")
		resp.Gender = stringFromExtra(extra, "gender")
		resp.Birthdate = stringFromExtra(extra, "birthdate")
		resp.ZoneInfo = stringFromExtra(extra, "zoneinfo")
		resp.Locale = stringFromExtra(extra, "locale")
		if ts := int64FromExtra(extra, "updated_at"); ts != 0 {
			resp.UpdatedAt = ts
		}
	}

	// "email" scope claims
	if _, ok := scopeSet[models.ScopeEmail]; ok {
		if e := stringFromExtra(extra, "email"); e != "" {
			resp.Email = e
		} else {
			resp.Email = user.Email
		}
		if v, exists := extra["email_verified"]; exists {
			if b, ok := v.(bool); ok {
				verified := b
				resp.EmailVerified = &verified
			}
		}
	}

	// "phone" scope claims
	if _, ok := scopeSet[models.ScopePhone]; ok {
		resp.PhoneNumber = stringFromExtra(extra, "phone_number")
		if v, exists := extra["phone_number_verified"]; exists {
			if b, ok := v.(bool); ok {
				verified := b
				resp.PhoneNumberVerified = &verified
			}
		}
	}

	// "address" scope claims
	if _, ok := scopeSet[models.ScopeAddress]; ok {
		if addrRaw, exists := extra["address"]; exists {
			if addrMap, ok := addrRaw.(map[string]any); ok {
				resp.Address = &models.AddressClaim{
					Formatted:     stringFromMap(addrMap, "formatted"),
					StreetAddress: stringFromMap(addrMap, "street_address"),
					Locality:      stringFromMap(addrMap, "locality"),
					Region:        stringFromMap(addrMap, "region"),
					PostalCode:    stringFromMap(addrMap, "postal_code"),
					Country:       stringFromMap(addrMap, "country"),
				}
			}
		}
	}

	return resp, nil
}

// stringFromExtra safely reads a string value from an Extra map.
func stringFromExtra(extra map[string]any, key string) string {
	if extra == nil {
		return ""
	}
	if v, ok := extra[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// int64FromExtra safely reads an int64 value from an Extra map.
func int64FromExtra(extra map[string]any, key string) int64 {
	if extra == nil {
		return 0
	}
	if v, ok := extra[key]; ok {
		switch n := v.(type) {
		case int64:
			return n
		case float64:
			return int64(n)
		case int:
			return int64(n)
		}
	}
	return 0
}

// stringFromMap safely reads a string from a map[string]any.
func stringFromMap(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
