package password

import (
	_ "embed"
	"strings"
	"sync"
)

// commonPasswords holds, one per line and lowercased, the passwords of 15 characters or more
// that appear in a list of one million leaked passwords (see common_passwords.LICENSE).
//
//go:embed common_passwords.txt
var commonPasswords string

// commonSet is built on first use, so that a process that never checks a password pays nothing.
var commonSet = sync.OnceValue(func() map[string]struct{} {
	lines := strings.Split(strings.TrimSpace(commonPasswords), "\n")
	set := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		set[line] = struct{}{}
	}
	return set
})

// IsCommon reports whether candidate, case ignored, is one of the passwords attackers try first.
// The list is embedded rather than fetched, so no password, or part of its hash, leaves the service.
func IsCommon(candidate string) bool {
	_, found := commonSet()[strings.ToLower(candidate)]
	return found
}
