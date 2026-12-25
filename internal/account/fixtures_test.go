package account_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
	"github.com/baseveo/baseveo-auth/internal/password"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const (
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

// testSiteURL is the application page email links open in the tests.
const testSiteURL = "https://app.example.com/auth/callback?lang=fr"

// recordingMailer keeps the emails the service sends instead of delivering them.
type recordingMailer struct {
	mutex sync.Mutex
	sent  []mail.Message
	// emails are those of sent with what ties them to an account and a token.
	emails []mailqueue.Email
	full   bool
}

func (mailer *recordingMailer) Admit(context.Context) error {
	mailer.mutex.Lock()
	defer mailer.mutex.Unlock()
	if mailer.full {
		return mailqueue.ErrFull
	}
	return nil
}

func (mailer *recordingMailer) Enqueue(_ context.Context, email mailqueue.Email) error {
	mailer.mutex.Lock()
	defer mailer.mutex.Unlock()
	mailer.sent = append(mailer.sent, email.Message)
	mailer.emails = append(mailer.emails, email)
	return nil
}

func (mailer *recordingMailer) setFull(full bool) {
	mailer.mutex.Lock()
	defer mailer.mutex.Unlock()
	mailer.full = full
}

func (mailer *recordingMailer) lastEmail(t *testing.T) mailqueue.Email {
	t.Helper()
	mailer.mutex.Lock()
	defer mailer.mutex.Unlock()
	require.NotEmpty(t, mailer.emails)
	return mailer.emails[len(mailer.emails)-1]
}

func (mailer *recordingMailer) messages() []mail.Message {
	mailer.mutex.Lock()
	defer mailer.mutex.Unlock()
	return slices.Clone(mailer.sent)
}

// emailMode says which email features a fixture turns on.
type emailMode int

const (
	emailOff emailMode = iota
	emailOn
	emailConfirmationRequired
)

type fixture struct {
	service      *account.Service
	accessTokens *accesstoken.Issuer
	clock        *testClock
	mailer       *recordingMailer
	store        *memoryStore
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	return newFixtureWithEmail(t, emailOff)
}

func newFixtureWithEmail(t *testing.T, mode emailMode) fixture {
	t.Helper()
	return newFixtureWith(t, mode, func(*account.Dependencies) {})
}

// newFixtureWith builds a fixture whose dependencies configure can change before the service is built.
func newFixtureWith(t *testing.T, mode emailMode, configure func(*account.Dependencies)) fixture {
	t.Helper()
	clock := &testClock{current: time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)}
	random := rand.NewChaCha8([32]byte{1})
	// A random source of its own, so that drawing the key does not shift the values tests expect.
	signingKey, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{9}))
	require.NoError(t, err)
	accessTokens, err := accesstoken.NewIssuer(signingKey, nil, testIssuer, testAccessTokenLifetime, clock.Now)
	require.NoError(t, err)

	store := newMemoryStore()
	mailer := &recordingMailer{}
	dependencies := account.Dependencies{
		Store:                store,
		PasswordHasher:       password.NewHasher(cheapHashing, random, 4),
		AccessTokens:         accessTokens,
		RefreshTokenLifetime: testRefreshTokenLifetime,
		Now:                  clock.Now,
		Random:               random,
	}
	if mode != emailOff {
		siteURL, err := url.Parse(testSiteURL)
		require.NoError(t, err)
		dependencies.Mailer = mailer
		dependencies.SiteURL = siteURL
		dependencies.EmailConfirmationRequired = mode == emailConfirmationRequired
	}
	configure(&dependencies)

	service, err := account.NewService(dependencies)
	require.NoError(t, err)
	return fixture{service: service, accessTokens: accessTokens, clock: clock, mailer: mailer, store: store}
}

// signUp signs up a user when confirmation is not required, so a session always comes back.
func (fixture fixture) signUp(t *testing.T, email, password string) (account.SignedIn, error) {
	t.Helper()
	result, err := fixture.service.SignUp(t.Context(), email, password, nil, "")
	if err != nil {
		return account.SignedIn{}, err
	}
	require.NotNil(t, result.Session)
	return *result.Session, nil
}

// emailCode returns the six-digit code in an email the service sent.
func emailCode(t *testing.T, message mail.Message) string {
	t.Helper()
	const marker = "Or enter this code: "
	start := strings.Index(message.Body, marker)
	require.GreaterOrEqual(t, start, 0, message.Body)
	return message.Body[start+len(marker) : start+len(marker)+6]
}

// linkToken returns the type and token of the link in an email the service sent.
func linkToken(t *testing.T, message mail.Message) (string, string) {
	t.Helper()
	start := strings.Index(message.Body, "https://")
	require.GreaterOrEqual(t, start, 0, message.Body)
	end := start + strings.IndexAny(message.Body[start:], " \n")
	link, err := url.Parse(message.Body[start:end])
	require.NoError(t, err)
	return link.Query().Get("type"), link.Query().Get("token")
}

// memoryStore is an in-memory account.Store with the same semantics as the Postgres one.
type memoryStore struct {
	mutex         sync.Mutex
	lastID        int
	users         map[string]account.StoredUser
	sessions      map[string]*memorySession
	refreshTokens map[string]*memoryRefreshToken
	// credentials are by hash.
	credentials   map[string]*memoryCredential
	oneTimeTokens map[string]*memoryOneTimeToken
	// codeFailures holds, by user ID, when each failed email code was tried.
	codeFailures map[string][]time.Time
	// factorFailures holds, by user ID, when each wrong second factor or recovery code was tried.
	factorFailures map[string][]time.Time
	// passwordFailures holds, by normalized address, when each failed password sign-in was tried.
	passwordFailures map[string][]time.Time
	oauth            memoryOAuth
	factors          map[string]*account.StoredFactor
	challenges       map[string]*memoryChallenge
	recoveryCodes    map[string][]*memoryRecoveryCode
}

type memoryOneTimeToken struct {
	userID             string
	purpose            account.Purpose
	email              string
	codeHash           string
	createdAt          time.Time
	expiresAt          time.Time
	used               bool
	failedCodeAttempts int
}

type memorySession struct {
	userID            string
	revoked           bool
	aal               string
	methods           []account.AuthenticationMethod
	reauthenticatedAt time.Time
	// Set for the session of an application only.
	application string
	lastUsedAt  time.Time
	expiresAt   time.Time
}

func (session *memorySession) describe(id string) account.Session {
	return account.Session{ID: id, AAL: session.aal, Methods: slices.Clone(session.methods)}
}

type memoryRefreshToken struct {
	sessionID string
	expiresAt time.Time
	used      bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		users:            map[string]account.StoredUser{},
		sessions:         map[string]*memorySession{},
		refreshTokens:    map[string]*memoryRefreshToken{},
		credentials:      map[string]*memoryCredential{},
		oneTimeTokens:    map[string]*memoryOneTimeToken{},
		codeFailures:     map[string][]time.Time{},
		factorFailures:   map[string][]time.Time{},
		passwordFailures: map[string][]time.Time{},
		oauth:            newMemoryOAuth(),
		factors:          map[string]*account.StoredFactor{},
		challenges:       map[string]*memoryChallenge{},
		recoveryCodes:    map[string][]*memoryRecoveryCode{},
	}
}

// sessionRevoked tells the tests whether a session was ended.
func (store *memoryStore) sessionRevoked(sessionID string) bool {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	return store.sessions[sessionID].revoked
}

func (store *memoryStore) newID() string {
	store.lastID++
	return "id-" + strconv.Itoa(store.lastID)
}

func (store *memoryStore) CreateUser(_ context.Context, newUser account.NewUser) (account.User, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, existing := range store.users {
		if newUser.Email != "" && existing.Email == newUser.Email {
			return account.User{}, account.ErrEmailTaken
		}
	}
	user := account.User{
		ID: store.newID(), Email: newUser.Email, IsAnonymous: newUser.IsAnonymous, CreatedAt: newUser.CreatedAt, UpdatedAt: newUser.CreatedAt,
		EmailConfirmedAt: newUser.EmailConfirmedAt, UserMetadata: account.Metadata{}.Merged(newUser.UserMetadata),
		AppMetadata: account.Metadata{
			"provider":  json.RawMessage(`"` + newUser.Provider + `"`),
			"providers": json.RawMessage(`["` + newUser.Provider + `"]`),
		},
	}
	store.users[user.ID] = account.StoredUser{User: user, PasswordHash: newUser.PasswordHash}
	return user, nil
}

func (store *memoryStore) UpdateUser(_ context.Context, id string, change func(*account.StoredUser) error, updatedAt time.Time) (account.User, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[id]
	if !found {
		return account.User{}, account.ErrUserNotFound
	}
	if err := change(&user); err != nil {
		return account.User{}, err
	}
	for otherID, other := range store.users {
		if otherID != id && user.Email != "" && other.Email == user.Email {
			return account.User{}, account.ErrEmailTaken
		}
	}
	user.UpdatedAt = updatedAt
	store.users[id] = user
	return user.User, nil
}

func (store *memoryStore) RecordSignIn(_ context.Context, userID, provider string, signedInAt time.Time) (account.User, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[userID]
	if !found {
		return account.User{}, account.ErrUserNotFound
	}
	user.LastSignInAt = signedInAt
	if provider != "" {
		var providers []string
		if err := json.Unmarshal(user.AppMetadata["providers"], &providers); err != nil {
			return account.User{}, err
		}
		if !slices.Contains(providers, provider) {
			providers = append(providers, provider)
		}
		encoded, err := json.Marshal(providers)
		if err != nil {
			return account.User{}, err
		}
		user.AppMetadata = user.AppMetadata.Merged(account.Metadata{"providers": encoded})
	}
	store.users[userID] = user
	return user.User, nil
}

func (store *memoryStore) DeleteIdentities(_ context.Context, userID string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for key, identity := range store.oauth.identities {
		if identity == userID {
			delete(store.oauth.identities, key)
		}
	}
	return nil
}

func (store *memoryStore) DeleteOneTimeTokens(_ context.Context, userID string, purpose account.Purpose) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for hash, token := range store.oneTimeTokens {
		if token.userID == userID && token.purpose == purpose && !token.used {
			delete(store.oneTimeTokens, hash)
		}
	}
	return nil
}

func (store *memoryStore) FindUserByEmail(_ context.Context, email string) (account.StoredUser, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, user := range store.users {
		if email != "" && user.Email == email {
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
		anonymousMatches := query.Anonymous == nil || *query.Anonymous == user.IsAnonymous
		if user.DeletedAt.IsZero() && strings.Contains(user.Email, query.EmailContains) && anonymousMatches {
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

func (store *memoryStore) StartSession(_ context.Context, newSession account.NewSession) (account.Session, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	sessionID := store.newID()
	session := &memorySession{
		userID: newSession.UserID, aal: account.AAL1,
		methods:           []account.AuthenticationMethod{{Method: newSession.Method, Timestamp: newSession.CreatedAt}},
		reauthenticatedAt: newSession.ReauthenticatedAt,
	}
	store.sessions[sessionID] = session
	return session.describe(sessionID), nil
}

func (store *memoryStore) ElevateSession(_ context.Context, sessionID string, method account.AuthenticationMethod) (account.Session, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	session, found := store.sessions[sessionID]
	if !found || session.revoked {
		return account.Session{}, account.ErrSessionNotFound
	}
	session.aal = account.AAL2
	session.methods = append(session.methods, method)
	session.reauthenticatedAt = method.Timestamp
	return session.describe(sessionID), nil
}

func (store *memoryStore) UseReauthentication(_ context.Context, userID, sessionID string, notBefore time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	session, found := store.sessions[sessionID]
	if !found || session.revoked || session.userID != userID || session.reauthenticatedAt.IsZero() || session.reauthenticatedAt.Before(notBefore) {
		return account.ErrReauthenticationNeeded
	}
	session.reauthenticatedAt = time.Time{}
	return nil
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

func (store *memoryStore) UseRefreshToken(_ context.Context, hash []byte, successor account.NewRefreshToken, issue func(account.UsedRefreshToken) error) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	token, found := store.refreshTokens[hex.EncodeToString(hash)]
	if !found {
		return account.ErrRefreshTokenNotFound
	}
	session := store.sessions[token.sessionID]
	if token.used {
		session.revoked = true
		return account.ErrRefreshTokenReused
	}
	err := issue(account.UsedRefreshToken{
		Session:        session.describe(token.sessionID),
		User:           store.users[session.userID].User,
		ExpiresAt:      token.expiresAt,
		SessionRevoked: session.revoked,
	})
	if err != nil {
		return err
	}
	token.used = true
	store.refreshTokens[hex.EncodeToString(successor.Hash)] = &memoryRefreshToken{sessionID: token.sessionID, expiresAt: successor.ExpiresAt}
	return nil
}

func (store *memoryStore) RevokeSession(_ context.Context, sessionID string, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if session, found := store.sessions[sessionID]; found {
		session.revoked = true
	}
	return nil
}

func (store *memoryStore) RevokeOtherSessions(_ context.Context, userID, keptSessionID string, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for sessionID, session := range store.sessions {
		if session.userID == userID && sessionID != keptSessionID {
			session.revoked = true
		}
	}
	return nil
}

func (store *memoryStore) UpdatePassword(_ context.Context, userID, passwordHash string, updatedAt time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[userID]
	if !found {
		return account.ErrUserNotFound
	}
	user.PasswordHash = passwordHash
	user.UpdatedAt = updatedAt
	store.users[userID] = user
	return nil
}

func (store *memoryStore) ReplacePasswordHash(_ context.Context, userID, currentHash, newHash string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[userID]
	if found && user.PasswordHash == currentHash {
		user.PasswordHash = newHash
		store.users[userID] = user
	}
	return nil
}

func (store *memoryStore) ConfirmEmail(_ context.Context, userID string, confirmedAt time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[userID]
	if found && user.EmailConfirmedAt.IsZero() {
		user.EmailConfirmedAt = confirmedAt
		store.users[userID] = user
	}
	return nil
}

func (store *memoryStore) SaveOneTimeToken(_ context.Context, token account.NewOneTimeToken, throttleSince time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if _, found := store.users[token.UserID]; !found {
		return account.ErrUserNotFound
	}
	for _, existing := range store.oneTimeTokens {
		if existing.userID == token.UserID && existing.purpose == token.Purpose && existing.createdAt.After(throttleSince) {
			return account.ErrTooManyEmails
		}
	}
	for hash, existing := range store.oneTimeTokens {
		if existing.userID == token.UserID && existing.purpose == token.Purpose && !existing.used {
			delete(store.oneTimeTokens, hash)
		}
	}
	store.oneTimeTokens[hex.EncodeToString(token.Hash)] = &memoryOneTimeToken{
		userID:    token.UserID,
		purpose:   token.Purpose,
		email:     token.Email,
		codeHash:  hex.EncodeToString(token.CodeHash),
		createdAt: token.CreatedAt,
		expiresAt: token.ExpiresAt,
	}
	return nil
}

func (store *memoryStore) AddOneTimeToken(_ context.Context, token account.NewOneTimeToken) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.oneTimeTokens[hex.EncodeToString(token.Hash)] = &memoryOneTimeToken{
		userID:    token.UserID,
		purpose:   token.Purpose,
		email:     token.Email,
		codeHash:  hex.EncodeToString(token.CodeHash),
		createdAt: token.CreatedAt,
		expiresAt: token.ExpiresAt,
	}
	return nil
}

func (store *memoryStore) UseOneTimeToken(_ context.Context, hash []byte, purpose account.Purpose, usedAt time.Time) (account.UsedOneTimeToken, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	token, found := store.oneTimeTokens[hex.EncodeToString(hash)]
	switch {
	case !found || token.purpose != purpose:
		return account.UsedOneTimeToken{}, account.ErrUnknownLink
	case token.used:
		return account.UsedOneTimeToken{}, account.ErrLinkUsed
	case !usedAt.Before(token.expiresAt):
		return account.UsedOneTimeToken{}, account.ErrLinkExpired
	}
	token.used = true
	return account.UsedOneTimeToken{UserID: token.userID, Email: token.email}, nil
}

func (store *memoryStore) RevokeAllSessions(_ context.Context, userID string, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, session := range store.sessions {
		if session.userID == userID {
			session.revoked = true
		}
	}
	return nil
}

func (store *memoryStore) UseOneTimeCode(_ context.Context, userID string, purpose account.Purpose, codeHash []byte, usedAt time.Time, limits account.CodeLimits) (string, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	windowStart := usedAt.Add(-limits.Window)
	failures := slices.DeleteFunc(store.codeFailures[userID], func(failedAt time.Time) bool { return !failedAt.After(windowStart) })
	store.codeFailures[userID] = failures
	if len(failures) >= limits.PerAccount {
		return "", &account.TooManyCodeAttemptsError{RetryAfter: slices.MinFunc(failures, time.Time.Compare).Sub(windowStart)}
	}
	for _, token := range store.oneTimeTokens {
		if token.userID != userID || token.purpose != purpose || token.used || !usedAt.Before(token.expiresAt) {
			continue
		}
		if token.codeHash == hex.EncodeToString(codeHash) && token.failedCodeAttempts < limits.PerCode {
			token.used = true
			return token.email, nil
		}
		token.failedCodeAttempts++
	}
	store.codeFailures[userID] = append(failures, usedAt)
	return "", account.ErrInvalidLink
}

func (store *memoryStore) ReservePasswordAttempt(_ context.Context, email string, at time.Time, limit account.FailureLimit) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	windowStart := at.Add(-limit.Window)
	failures := slices.DeleteFunc(store.passwordFailures[email], func(failedAt time.Time) bool { return !failedAt.After(windowStart) })
	if len(failures) >= limit.Maximum {
		store.passwordFailures[email] = failures
		return &account.AttemptLimitError{Kind: account.ErrTooManySignInAttempts, RetryAfter: slices.MinFunc(failures, time.Time.Compare).Sub(windowStart)}
	}
	store.passwordFailures[email] = append(failures, at)
	return nil
}

func (store *memoryStore) ClearPasswordFailures(_ context.Context, email string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	delete(store.passwordFailures, email)
	return nil
}
