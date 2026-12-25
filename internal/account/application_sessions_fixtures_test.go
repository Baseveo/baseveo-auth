package account_test

import (
	"context"
	"encoding/hex"
	"slices"
	"time"

	"github.com/baseveo/baseveo-auth/internal/account"
)

type memoryCredential struct {
	id                string
	sessionID         string
	aal               string
	methods           []account.AuthenticationMethod
	reauthenticatedAt time.Time
	waiting           bool
	replaced          bool
}

func (store *memoryStore) StartApplicationSession(_ context.Context, newSession account.NewApplicationSession) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if user, found := store.users[newSession.UserID]; !found || user.SessionEpoch != newSession.SessionEpoch {
		return account.ErrSessionRevoked
	}
	methods := []account.AuthenticationMethod{{Method: newSession.Method, Timestamp: newSession.CreatedAt}}
	sessionID := store.newID()
	store.sessions[sessionID] = &memorySession{
		userID: newSession.UserID, aal: account.AAL1, methods: methods,
		application: newSession.Application, lastUsedAt: newSession.CreatedAt, expiresAt: newSession.ExpiresAt,
	}
	store.credentials[hex.EncodeToString(newSession.CredentialHash)] = &memoryCredential{
		id: store.newID(), sessionID: sessionID, aal: account.AAL1, methods: methods, reauthenticatedAt: newSession.ReauthenticatedAt,
	}
	return nil
}

func (store *memoryStore) FindCredential(_ context.Context, hash []byte) (account.CheckedCredential, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	credential, found := store.credentials[hex.EncodeToString(hash)]
	if !found {
		return account.CheckedCredential{}, account.ErrUnknownSession
	}
	session := store.sessions[credential.sessionID]
	return account.CheckedCredential{
		ID:          credential.id,
		Session:     account.Session{ID: credential.sessionID, AAL: credential.aal, Methods: slices.Clone(credential.methods)},
		Application: session.application, Waiting: credential.waiting, Replaced: credential.replaced, Revoked: session.revoked,
		LastUsedAt: session.lastUsedAt, ExpiresAt: session.expiresAt, User: store.users[session.userID].User,
	}, nil
}

// openCredential finds a credential that can still change its session. The mutex is held.
func (store *memoryStore) openCredential(id string) (*memoryCredential, error) {
	for _, credential := range store.credentials {
		if credential.id != id {
			continue
		}
		if store.sessions[credential.sessionID].revoked {
			return nil, account.ErrApplicationSessionEnded
		}
		if credential.replaced {
			return nil, account.ErrCredentialReplaced
		}
		return credential, nil
	}
	return nil, account.ErrApplicationSessionEnded
}

// replaceCredentials replaces those of the session that replaces selects. The mutex is held.
func (store *memoryStore) replaceCredentials(sessionID string, replaces func(*memoryCredential) bool) {
	for _, credential := range store.credentials {
		if credential.sessionID == sessionID && replaces(credential) {
			credential.replaced = true
		}
	}
}

func (store *memoryStore) ActivateCredential(_ context.Context, credentialID string, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	credential, err := store.openCredential(credentialID)
	if err != nil || !credential.waiting {
		return err
	}
	store.replaceCredentials(credential.sessionID, func(other *memoryCredential) bool { return other != credential })
	credential.waiting = false
	return nil
}

func (store *memoryStore) RecordSessionUse(_ context.Context, sessionID string, at, notAfter time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if session := store.sessions[sessionID]; !session.revoked && !session.lastUsedAt.After(notAfter) {
		session.lastUsedAt = at
	}
	return nil
}

func (store *memoryStore) ElevateCredential(_ context.Context, elevation account.CredentialElevation) (time.Time, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	credential, err := store.openCredential(elevation.CredentialID)
	if err != nil {
		return time.Time{}, err
	}
	store.replaceCredentials(credential.sessionID, func(other *memoryCredential) bool { return other.waiting })
	store.credentials[hex.EncodeToString(elevation.Hash)] = &memoryCredential{
		id: store.newID(), sessionID: credential.sessionID, aal: account.AAL2,
		methods:           append(slices.Clone(credential.methods), elevation.Method),
		reauthenticatedAt: elevation.Method.Timestamp, waiting: true,
	}
	return store.sessions[credential.sessionID].expiresAt, nil
}

func (store *memoryStore) UseCredentialReauthentication(_ context.Context, userID, credentialID string, notBefore time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	credential, err := store.openCredential(credentialID)
	if err != nil || store.sessions[credential.sessionID].userID != userID ||
		credential.reauthenticatedAt.IsZero() || credential.reauthenticatedAt.Before(notBefore) {
		return account.ErrReauthenticationNeeded
	}
	credential.reauthenticatedAt = time.Time{}
	return nil
}

func (store *memoryStore) ChangePassword(_ context.Context, change account.PasswordChange) (time.Time, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	user, found := store.users[change.UserID]
	if !found {
		return time.Time{}, account.ErrUserNotFound
	}
	var credential *memoryCredential
	if change.CredentialID != "" {
		var err error
		if credential, err = store.openCredential(change.CredentialID); err != nil {
			return time.Time{}, err
		}
	}
	user.PasswordHash, user.UpdatedAt = change.PasswordHash, change.ChangedAt
	store.users[change.UserID] = user
	store.endSessions(change.UserID, change.SessionID)
	if credential == nil {
		return time.Time{}, nil
	}
	store.replaceCredentials(credential.sessionID, func(*memoryCredential) bool { return true })
	store.credentials[hex.EncodeToString(change.NewCredentialHash)] = &memoryCredential{
		id: store.newID(), sessionID: credential.sessionID, aal: credential.aal, methods: slices.Clone(credential.methods),
	}
	return store.sessions[credential.sessionID].expiresAt, nil
}
