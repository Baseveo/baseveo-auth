package password_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-auth/internal/password"
)

func TestCommonPasswordsAreRecognizedWhateverTheirCase(t *testing.T) {
	tests := []struct {
		name      string
		candidate string
		expected  bool
	}{
		{name: "listed", candidate: "passwordpassword", expected: true},
		{name: "listed, other case", candidate: "QwertyuiopAsdfgh", expected: true},
		{name: "listed, 8 characters", candidate: "12345678", expected: true},
		{name: "listed, 9 characters, other case", candidate: "Password1", expected: true},
		{name: "first of the list", candidate: "!!!semen!!!", expected: true},
		{name: "last of the list", candidate: "~~~~~~~~~~~~~", expected: true},
		{name: "shorter than 8 characters, not listed", candidate: "123456", expected: false},
		{name: "not listed", candidate: "correct horse battery staple", expected: false},
		{name: "empty", candidate: "", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, password.IsCommon(test.candidate))
		})
	}
}
