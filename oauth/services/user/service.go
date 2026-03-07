package user

import (
	"github.com/PQAuth/pqauth-core/models"
	"github.com/PQAuth/pqauth-svr-core/utils"
	"github.com/PQAuth/pqauth-svr-core/utils/storage/interfaces"
	"golang.org/x/crypto/bcrypt"
)

// bcryptCost is the bcrypt work factor. 12 is a reasonable default for 2026 hardware.
const bcryptCost = 12

// IUserService defines the interface for user management operations
type IUserService interface {
	// AuthenticateUser validates user credentials and returns the user
	AuthenticateUser(username, password string) (*models.User, error)

	// GetUser retrieves a user by ID
	GetUser(userID string) (*models.User, error)

	// GetUserByUsername retrieves a user by username
	GetUserByUsername(username string) (*models.User, error)

	// ValidatePassword checks if the provided password matches the user's bcrypt hash
	ValidatePassword(user *models.User, password string) bool

	// HashPassword hashes a plaintext password using bcrypt for storage
	HashPassword(password string) (string, error)
}

// UserService implements user management operations
type UserService struct {
	db interfaces.IPersistentDB
}

// NewUserService creates a new user service
func NewUserService(database interfaces.IPersistentDB) *UserService {
	return &UserService{db: database}
}

// AuthenticateUser validates user credentials and returns the user
func (s *UserService) AuthenticateUser(username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, utils.NewAccessDeniedError("invalid credentials")
	}

	user, err := s.db.GetUserByUsername(username)
	if err != nil {
		return nil, utils.NewAccessDeniedError("invalid credentials")
	}

	if !s.ValidatePassword(user, password) {
		return nil, utils.NewAccessDeniedError("invalid credentials")
	}

	return user, nil
}

// GetUser retrieves a user by ID
func (s *UserService) GetUser(userID string) (*models.User, error) {
	if userID == "" {
		return nil, utils.NewInvalidRequestError("user_id is required")
	}

	user, err := s.db.GetUser(userID)
	if err != nil {
		return nil, utils.NewInvalidRequestError("user not found")
	}

	return user, nil
}

// GetUserByUsername retrieves a user by username
func (s *UserService) GetUserByUsername(username string) (*models.User, error) {
	if username == "" {
		return nil, utils.NewInvalidRequestError("username is required")
	}

	user, err := s.db.GetUserByUsername(username)
	if err != nil {
		return nil, utils.NewInvalidRequestError("user not found")
	}

	return user, nil
}

// HashPassword hashes a plaintext password using bcrypt for storage.
func (s *UserService) HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// ValidatePassword checks if the provided plaintext password matches the bcrypt hash
// stored in user.Password. Uses constant-time comparison internally (bcrypt).
func (s *UserService) ValidatePassword(user *models.User, password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password))
	return err == nil
}
