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
		{name: "not listed", candidate: "correct horse battery staple", expected: false},
		{name: "empty", candidate: "", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, password.IsCommon(test.candidate))
		})
	}
}
