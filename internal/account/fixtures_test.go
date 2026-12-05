package account_test

import (
	"context"
	"encoding/hex"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/password"
)

const (
	testSecret               = "test-secret-of-at-least-thirty-two-bytes"
	testIssuer               = "baseveo-auth-test"
	testAccessTokenLifetime  = 15 * time.Minute
	testRefreshTokenLifetime = 24 * time.Hour
)

// cheapHashing keeps the tests fast; production uses password.RecommendedParameters.
var cheapHashing = password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// testClock is a clock the tests move forward by hand.
type testClock struct {
	current time.Time
}

func (clock *testClock) Now() time.Time { return clock.current }

func (clock *testClock) Advance(duration time.Duration) { clock.current = clock.current.Add(duration) }

type fixture struct {
	service      *account.Service
	accessTokens *accesstoken.Issuer
	clock        *testClock
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	clock := &testClock{current: time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)}
	random := rand.NewChaCha8([32]byte{1})
	accessTokens := accesstoken.NewIssuer([]byte(testSecret), testIssuer, testAccessTokenLifetime, clock.Now)

	service, err := account.NewService(account.Dependencies{
		Store:                newMemoryStore(),
		PasswordHasher:       password.NewHasher(cheapHashing, random),
		AccessTokens:         accessTokens,
		RefreshTokenLifetime: testRefreshTokenLifetime,
		Now:                  clock.Now,
		Random:               random,
	})
	require.NoError(t, err)
	return fixture{service: service, accessTokens: accessTokens, clock: clock}
}

// memoryStore is an in-memory account.Store with the same semantics as the Postgres one.
type memoryStore struct {
	mutex         sync.Mutex
	lastID        int
	users         map[string]account.StoredUser
	sessions      map[string]*memorySession
	refreshTokens map[string]*memoryRefreshToken
}

type memorySession struct {
	userID  string
	revoked bool
}

type memoryRefreshToken struct {
	sessionID string
	expiresAt time.Time
	used      bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		users:         map[string]account.StoredUser{},
		sessions:      map[string]*memorySession{},
		refreshTokens: map[string]*memoryRefreshToken{},
	}
}

func (store *memoryStore) newID() string {
	store.lastID++
	return "id-" + strconv.Itoa(store.lastID)
}

func (store *memoryStore) CreateUser(_ context.Context, newUser account.NewUser) (account.User, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, existing := range store.users {
		if existing.Email == newUser.Email {
			return account.User{}, account.ErrEmailTaken
		}
	}
	user := account.User{ID: store.newID(), Email: newUser.Email, CreatedAt: newUser.CreatedAt}
	store.users[user.ID] = account.StoredUser{User: user, PasswordHash: newUser.PasswordHash}
	return user, nil
}

func (store *memoryStore) FindUserByEmail(_ context.Context, email string) (account.StoredUser, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, user := range store.users {
		if user.Email == email {
			return user, nil
		}
	}
	return account.StoredUser{}, account.ErrUserNotFound
}

func (store *memoryStore) FindUserByID(_ context.Context, id string) (account.User, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[id]
	if !found {
		return account.User{}, account.ErrUserNotFound
	}
	return user.User, nil
}

func (store *memoryStore) ListUsers(_ context.Context, query account.UserQuery) (account.UsersPage, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	var matched []account.User
	for _, user := range store.users {
		if strings.Contains(user.Email, query.EmailContains) {
			matched = append(matched, user.User)
		}
	}
	slices.SortFunc(matched, func(first, second account.User) int {
		if order := second.CreatedAt.Compare(first.CreatedAt); order != 0 {
			return order
		}
		return strings.Compare(first.ID, second.ID)
	})
	page := account.UsersPage{Users: []account.User{}, Total: len(matched)}
	if query.Offset < len(matched) {
		page.Users = append(page.Users, matched[query.Offset:min(query.Offset+query.Limit, len(matched))]...)
	}
	return page, nil
}

func (store *memoryStore) DeleteUser(_ context.Context, id string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if _, found := store.users[id]; !found {
		return account.ErrUserNotFound
	}
	delete(store.users, id)
	for sessionID, session := range store.sessions {
		if session.userID == id {
			delete(store.sessions, sessionID)
			for hash, token := range store.refreshTokens {
				if token.sessionID == sessionID {
					delete(store.refreshTokens, hash)
				}
			}
		}
	}
	return nil
}

func (store *memoryStore) StartSession(_ context.Context, userID string, _ time.Time) (string, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	sessionID := store.newID()
	store.sessions[sessionID] = &memorySession{userID: userID}
	return sessionID, nil
}

func (store *memoryStore) SaveRefreshToken(_ context.Context, token account.NewRefreshToken) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.refreshTokens[hex.EncodeToString(token.Hash)] = &memoryRefreshToken{
		sessionID: token.SessionID,
		expiresAt: token.ExpiresAt,
	}
	return nil
}

func (store *memoryStore) UseRefreshToken(_ context.Context, hash []byte, _ time.Time) (account.UsedRefreshToken, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	token, found := store.refreshTokens[hex.EncodeToString(hash)]
	if !found {
		return account.UsedRefreshToken{}, account.ErrRefreshTokenNotFound
	}
	if token.used {
		return account.UsedRefreshToken{SessionID: token.sessionID}, account.ErrRefreshTokenReused
	}
	token.used = true
	session := store.sessions[token.sessionID]
	return account.UsedRefreshToken{
		SessionID:      token.sessionID,
		UserID:         session.userID,
		ExpiresAt:      token.expiresAt,
		SessionRevoked: session.revoked,
	}, nil
}

func (store *memoryStore) RevokeSession(_ context.Context, sessionID string, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if session, found := store.sessions[sessionID]; found {
		session.revoked = true
	}
	return nil
}
