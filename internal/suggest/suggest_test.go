package suggest_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baseveo/baseveo-auth/internal/suggest"
)

func TestSuggestsTheNameAMistypedOneWasMeantToBe(t *testing.T) {
	tests := []struct {
		name       string
		typed      string
		candidates []string
		expected   string
	}{
		{name: "missing letter", typed: "todo", candidates: []string{"todos", "tags"}, expected: "todos"},
		{name: "swapped letters", typed: "titel", candidates: []string{"id", "title", "done"}, expected: "title"},
		{name: "different case", typed: "Title", candidates: []string{"title"}, expected: "title"},
		{name: "accented name", typed: "prénon", candidates: []string{"prénom"}, expected: "prénom"},
		{name: "tie goes to the first name alphabetically", typed: "bat", candidates: []string{"cat", "bar"}, expected: "bar"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			suggestion := suggest.Closest(test.typed, test.candidates)

			assert.Equal(t, test.expected, suggestion)
		})
	}
}

func TestSuggestsNothingWhenNoNameIsClose(t *testing.T) {
	tests := []struct {
		name       string
		typed      string
		candidates []string
	}{
		{name: "unrelated name", typed: "invoices", candidates: []string{"todos", "tags"}},
		{name: "short name two edits away", typed: "ab", candidates: []string{"cd"}},
		{name: "no candidates", typed: "todos", candidates: nil},
		{name: "only the same name", typed: "todos", candidates: []string{"todos"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			suggestion := suggest.Closest(test.typed, test.candidates)

			assert.Empty(t, suggestion)
		})
	}
}
