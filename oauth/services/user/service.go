package user

import (
	"github.com/PQAuth/pqauth-core/cryptography"
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-core/oauth/config"
	"github.com/PQAuth/pqauth-core/utils/storage/interfaces"
)

// IUserService defines the interface for user management operations
type IUserService interface {
	// AuthenticateUser validates user credentials and returns the user
	AuthenticateUser(username, password string) (*models.User, error)

	// GetUser retrieves a user by ID
	GetUser(userID string) (*models.User, error)

	// GetUserByUsername retrieves a user by username
	GetUserByUsername(username string) (*models.User, error)

	// ValidatePassword checks if the provided password matches the user's password
	ValidatePassword(user *models.User, password string) bool
}

// UserService implements user management operations
type UserService struct {
	db     interfaces.IPersistentDB
	hasher cryptography.Hasher
}

// NewUserService creates a new user service
func NewUserService(database interfaces.IPersistentDB, hasher cryptography.Hasher) *UserService {
	return &UserService{
		db:     database,
		hasher: hasher,
	}
}

// AuthenticateUser validates user credentials and returns the user
func (s *UserService) AuthenticateUser(username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, config.NewAccessDeniedError("invalid credentials")
	}

	user, err := s.db.GetUserByUsername(username)
	if err != nil {
		return nil, config.NewAccessDeniedError("invalid credentials")
	}

	if !s.ValidatePassword(user, password) {
		return nil, config.NewAccessDeniedError("invalid credentials")
	}

	return user, nil
}

// GetUser retrieves a user by ID
func (s *UserService) GetUser(userID string) (*models.User, error) {
	if userID == "" {
		return nil, config.NewInvalidRequestError("user_id is required")
	}

	user, err := s.db.GetUser(userID)
	if err != nil {
		return nil, config.NewInvalidRequestError("user not found")
	}

	return user, nil
}

// GetUserByUsername retrieves a user by username
func (s *UserService) GetUserByUsername(username string) (*models.User, error) {
	if username == "" {
		return nil, config.NewInvalidRequestError("username is required")
	}

	user, err := s.db.GetUserByUsername(username)
	if err != nil {
		return nil, config.NewInvalidRequestError("user not found")
	}

	return user, nil
}

// ValidatePassword checks if the provided password matches the user's password
// This implementation assumes passwords are hashed with SHA256
// You should use a proper password hashing algorithm like bcrypt or argon2 in production
func (s *UserService) ValidatePassword(user *models.User, password string) bool {
	// Hash the provided password
	hashedPassword, err := s.hasher.HashString(password, cryptography.SHA256)
	if err != nil {
		return false
	}

	// Compare with stored hash
	return user.Password == hashedPassword
}
