package password

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"strings"
	"sync"
)

// compressedCommonPasswords holds, one per line, lowercased and sorted byte by byte, the passwords
// of 8 characters or more that appear in a list of one million leaked passwords (see
// common_passwords.LICENSE). 8 is the lowest PASSWORD_MIN_LENGTH accepts, so the list covers every
// password that the length rule lets through.
//
//go:embed common_passwords.txt.gz
var compressedCommonPasswords []byte

// commonPasswords is decompressed on first use, so that a process that never checks a password
// pays nothing. It is searched in place rather than loaded into a map: about 4.8 MB instead of
// several times that.
var commonPasswords = sync.OnceValue(func() string {
	reader, err := gzip.NewReader(bytes.NewReader(compressedCommonPasswords))
	if err != nil {
		panic("password: read the embedded list of common passwords: " + err.Error())
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		panic("password: read the embedded list of common passwords: " + err.Error())
	}
	list := string(content)
	if !strings.HasSuffix(list, "\n") {
		list += "\n"
	}
	return list
})

// IsCommon reports whether candidate, case ignored, is one of the passwords attackers try first.
// The list is embedded rather than fetched, so no password, or part of its hash, leaves the service.
func IsCommon(candidate string) bool {
	return containsLine(commonPasswords(), strings.ToLower(candidate))
}

// containsLine reports whether target is one of the lines of list, which holds lines sorted byte
// by byte, each ended by "\n". It is a binary search on byte offsets: lo and hi stay at the start
// of a line, and each step compares target with the line around the middle.
func containsLine(list, target string) bool {
	lo, hi := 0, len(list)
	for lo < hi {
		middle := lo + (hi-lo)/2
		start := lo + strings.LastIndexByte(list[lo:middle], '\n') + 1
		end := start + strings.IndexByte(list[start:], '\n')
		switch line := list[start:end]; {
		case target == line:
			return true
		case target < line:
			hi = start
		default:
			lo = end + 1
		}
	}
	return false
}
