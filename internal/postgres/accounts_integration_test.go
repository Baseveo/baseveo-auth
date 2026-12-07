//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/postgres"
	"github.com/baseveo/baseveo-go/migrate"
)

func TestNewUsersStartWithTheirMetadataAndProvider(t *testing.T) {
	store := newStore(t)

	user, err := store.CreateUser(t.Context(), account.NewUser{
		Email: "alice@example.com", CreatedAt: now, UserMetadata: account.Metadata{"name": json.RawMessage(`"Alice"`)}, Provider: "github",
	})

	require.NoError(t, err)
	found, err := store.FindUserByID(t.Context(), user.ID)
	require.NoError(t, err)
	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`)}, found.UserMetadata)
	assert.Equal(t, account.Metadata{"provider": json.RawMessage(`"github"`), "providers": json.RawMessage(`["github"]`)}, found.AppMetadata)
}

func TestUpdateUserWritesEveryChangedField(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	later := now.Add(time.Hour)

	updated, err := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.NewEmail = "alice@new.example.com"
		stored.BannedUntil = later
		stored.AppMetadata = stored.AppMetadata.Merged(account.Metadata{"plan": json.RawMessage(`"pro"`)})
		return nil
	}, later)

	require.NoError(t, err)
	assert.Equal(t, "alice@new.example.com", updated.NewEmail)
	assert.True(t, later.Equal(updated.BannedUntil))
	assert.True(t, later.Equal(updated.UpdatedAt))
	assert.JSONEq(t, `"pro"`, string(updated.AppMetadata["plan"]))
}

func TestUpdateUserWritesNothingWhenTheChangeFails(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	refusal := errors.New("refused")

	_, err := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.Email = "mallory@example.com"
		return refusal
	}, now)

	require.ErrorIs(t, err, refusal)
	found, findErr := store.FindUserByID(t.Context(), user.ID)
	require.NoError(t, findErr)
	assert.Equal(t, "alice@example.com", found.Email)
}

func TestUpdateUserRefusesAnAddressInUseAndUnknownUsers(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	_, err := store.CreateUser(t.Context(), account.NewUser{Email: "bob@example.com", CreatedAt: now})
	require.NoError(t, err)

	_, takenErr := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.Email = "bob@example.com"
		return nil
	}, now)
	_, unknownErr := store.UpdateUser(t.Context(), "not-a-uuid", func(*account.StoredUser) error { return nil }, now)

	require.ErrorIs(t, takenErr, account.ErrEmailTaken)
	require.ErrorIs(t, unknownErr, account.ErrUserNotFound)
}

func TestRecordSignInAddsAProviderOnceAndKeepsTheFirst(t *testing.T) {
	store := newStore(t)
	user, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", CreatedAt: now, Provider: "email"})
	require.NoError(t, err)

	_, err = store.RecordSignIn(t.Context(), user.ID, "github", now)
	require.NoError(t, err)
	signedIn, err := store.RecordSignIn(t.Context(), user.ID, "github", now.Add(time.Minute))

	require.NoError(t, err)
	assert.JSONEq(t, `{"provider":"email","providers":["email","github"]}`, marshalMetadata(t, signedIn.AppMetadata))
	assert.True(t, now.Add(time.Minute).Equal(signedIn.LastSignInAt))
}

func TestRecordSignInWithoutProviderOnlySetsTheTime(t *testing.T) {
	store := newStore(t)
	user, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", CreatedAt: now, Provider: "email"})
	require.NoError(t, err)

	signedIn, err := store.RecordSignIn(t.Context(), user.ID, "", now)

	require.NoError(t, err)
	assert.JSONEq(t, `{"provider":"email","providers":["email"]}`, marshalMetadata(t, signedIn.AppMetadata))
}

func TestListUsersLeavesTheSoftlyDeletedOut(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	_, err := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.DeletedAt = now
		return nil
	}, now)
	require.NoError(t, err)

	page, err := store.ListUsers(t.Context(), account.UserQuery{Limit: 10})

	require.NoError(t, err)
	assert.Empty(t, page.Users)
	assert.Zero(t, page.Total)
}

func TestAnEmailChangeTokenKeepsItsAddress(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	tokenSum, codeSum := sha256.Sum256([]byte("link")), sha256.Sum256([]byte("123456"))
	err := store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: tokenSum[:], CodeHash: codeSum[:], UserID: user.ID, Purpose: account.PurposeEmailChange,
		Email: "alice@new.example.com", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now.Add(-time.Minute))
	require.NoError(t, err)

	used, err := store.UseOneTimeToken(t.Context(), tokenSum[:], account.PurposeEmailChange, now)

	require.NoError(t, err)
	assert.Equal(t, account.UsedOneTimeToken{UserID: user.ID, Email: "alice@new.example.com"}, used)
}

func TestDeleteOneTimeTokensMakesPendingLinksUnusable(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	hash := saveOneTimeToken(t, store, user.ID, account.PurposeEmailChange, "link", now)

	require.NoError(t, store.DeleteOneTimeTokens(t.Context(), user.ID, account.PurposeEmailChange))

	_, err := store.UseOneTimeToken(t.Context(), hash, account.PurposeEmailChange, now)
	require.ErrorIs(t, err, account.ErrUnknownLink)
}

func TestDeleteIdentitiesUnlinksEveryProviderAccount(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.LinkIdentity(t.Context(), account.NewIdentity{UserID: user.ID, Provider: "github", ProviderUserID: "42", Email: "alice@example.com", SignedInAt: now}))

	require.NoError(t, store.DeleteIdentities(t.Context(), user.ID))

	_, err := store.SignInIdentity(t.Context(), "github", "42", now)
	require.ErrorIs(t, err, account.ErrUserNotFound)
}

func TestMigrationGivesExistingUsersTheProvidersTheyUsed(t *testing.T) {
	databaseURL := os.Getenv(databaseURLVariable)
	if databaseURL == "" {
		t.Skipf("%s is not set", databaseURLVariable)
	}
	pool, err := pgxpool.New(t.Context(), databaseURL)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(t.Context(), "DROP SCHEMA IF EXISTS auth CASCADE")
	require.NoError(t, err)
	migrateUpTo(t, pool, "0001_accounts.sql", "0002_emails.sql", "0003_magic_links.sql", "0004_oauth.sql")
	_, err = pool.Exec(t.Context(), `
		INSERT INTO auth.users (id, email, password_hash, created_at, updated_at) VALUES
			('00000000-0000-4000-8000-000000000001', 'alice@example.com', 'hash', $1, $1),
			('00000000-0000-4000-8000-000000000002', 'bob@example.com', NULL, $1, $1),
			('00000000-0000-4000-8000-000000000003', 'carol@example.com', NULL, $1, $1)`, now)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `
		INSERT INTO auth.identities (user_id, provider, provider_user_id, email, created_at, last_sign_in_at) VALUES
			('00000000-0000-4000-8000-000000000001', 'github', '1', 'alice@example.com', $1, $1),
			('00000000-0000-4000-8000-000000000002', 'google', '2', 'bob@example.com', $1, $1)`, now.Add(time.Hour))
	require.NoError(t, err)

	require.NoError(t, postgres.Migrate(t.Context(), pool))

	store := postgres.NewStore(pool)
	expected := map[string]string{
		"00000000-0000-4000-8000-000000000001": `{"provider":"email","providers":["email","github"]}`,
		"00000000-0000-4000-8000-000000000002": `{"provider":"google","providers":["google"]}`,
		"00000000-0000-4000-8000-000000000003": `{"provider":"email","providers":["email"]}`,
	}
	actual := map[string]string{}
	for id := range expected {
		user, err := store.FindUserByID(t.Context(), id)
		require.NoError(t, err)
		actual[id] = marshalMetadata(t, user.AppMetadata)
	}
	assert.Equal(t, expected, actual)
}

// migrateUpTo applies only the named migrations, as a database deployed before the next one.
func migrateUpTo(t *testing.T, pool *pgxpool.Pool, names ...string) {
	t.Helper()
	migrations := os.DirFS("migrations")
	files := fstest.MapFS{}
	for _, name := range names {
		data, err := fs.ReadFile(migrations, name)
		require.NoError(t, err)
		files[name] = &fstest.MapFile{Data: data}
	}
	require.NoError(t, migrate.Run(t.Context(), pool, migrate.Plan{Schema: "auth", Files: files}))
}

func marshalMetadata(t *testing.T, metadata account.Metadata) string {
	t.Helper()
	encoded, err := json.Marshal(metadata)
	require.NoError(t, err)
	return string(encoded)
}
