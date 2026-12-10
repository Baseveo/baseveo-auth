package password

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainsLineFindsEveryLineAndNothingElse(t *testing.T) {
	list := "alpha\nbravo\ncharlie\ndelta\necho\n"
	for _, line := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		assert.True(t, containsLine(list, line), line)
	}
	for _, absent := range []string{"", "a", "alph", "alphaa", "bravo\n", "c", "zulu", "\n"} {
		assert.False(t, containsLine(list, absent), absent)
	}
	assert.False(t, containsLine("", "alpha"))
}

func TestEveryEmbeddedCommonPasswordIsFound(t *testing.T) {
	list := commonPasswords()
	lines := strings.Split(strings.TrimSuffix(list, "\n"), "\n")
	require.Greater(t, len(lines), 400_000)

	for index, line := range lines {
		if index > 0 {
			require.Less(t, lines[index-1], line, "the list must be sorted byte by byte and without duplicates")
		}
		require.Equal(t, strings.ToLower(line), line, "the list must be lowercased")
		require.True(t, containsLine(list, line), line)
	}
}
