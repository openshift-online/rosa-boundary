package timefilter

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ParseSince parses an RFC3339 timestamp or a positive integer with an s, m, h, or d suffix.
func ParseSince(since string) (*time.Time, error) {
	if t, err := time.Parse(time.RFC3339, since); err == nil {
		return &t, nil
	}

	since = strings.TrimSpace(since)
	if len(since) < 2 {
		return nil, fmt.Errorf("invalid duration: %s", since)
	}

	unit := since[len(since)-1]
	numStr := since[:len(since)-1]
	num, err := strconv.Atoi(numStr)
	if err != nil {
		return nil, fmt.Errorf("invalid duration: %s", since)
	}
	if num <= 0 {
		return nil, fmt.Errorf("duration must be positive: %s", since)
	}

	var multiplier int64
	switch unit {
	case 's':
		multiplier = int64(time.Second)
	case 'm':
		multiplier = int64(time.Minute)
	case 'h':
		multiplier = int64(time.Hour)
	case 'd':
		multiplier = 24 * int64(time.Hour)
	default:
		return nil, fmt.Errorf("unknown duration unit: %c", unit)
	}

	const maxDurationNs = int64(math.MaxInt64)
	if int64(num) > maxDurationNs/multiplier {
		return nil, fmt.Errorf("duration too large: %s", since)
	}
	d := time.Duration(int64(num) * multiplier)

	t := time.Now().UTC().Add(-d)
	return &t, nil
}
