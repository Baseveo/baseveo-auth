package mailqueue

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// statuses lists every status in the order WriteStatus prints them.
var statuses = []Status{StatusPending, StatusSending, StatusSent, StatusFailed, StatusUncertain, StatusExpired}

// WriteStatus prints statistics, one status per line, then the age of the oldest waiting email.
func WriteStatus(writer io.Writer, statistics Statistics, now time.Time) error {
	var lines strings.Builder
	for _, status := range statuses {
		fmt.Fprintf(&lines, "%s: %d\n", status, statistics.Counts[status])
	}
	if !statistics.OldestWaiting.IsZero() {
		fmt.Fprintf(&lines, "oldest waiting: %s\n", now.Sub(statistics.OldestWaiting).Round(time.Second))
	}
	if _, err := io.WriteString(writer, lines.String()); err != nil {
		return fmt.Errorf("print email status: %w", err)
	}
	return nil
}
