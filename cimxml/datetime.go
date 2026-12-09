package cimxml

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	dmtfTimestampLen = 25
	hoursPerDay      = 24
	secondsPerMinute = 60
)

// ParseCIMDateTime parses a CIM_DateTime value in either ISO 8601 format
// (e.g. "2026-12-09T10:30:00Z") or DMTF DSP0004 format
// ("yyyymmddHHMMSS.mmmmmmsUUU", with '*' wildcards normalized to 0/1).
func ParseCIMDateTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty CIM datetime")
	}
	if len(s) == dmtfTimestampLen && s[14] == '.' && (s[21] == '+' || s[21] == '-') {
		return parseDMTFTimestamp(s)
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02T15:04:05.999999999", s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unsupported CIM datetime %q", raw)
}

func parseDMTFTimestamp(s string) (time.Time, error) {
	year, err := parseDMTFField(s[0:4], 1, "year")
	if err != nil {
		return time.Time{}, err
	}
	month, err := parseDMTFField(s[4:6], 1, "month")
	if err != nil {
		return time.Time{}, err
	}
	day, err := parseDMTFField(s[6:8], 1, "day")
	if err != nil {
		return time.Time{}, err
	}
	hour, err := parseDMTFField(s[8:10], 0, "hour")
	if err != nil {
		return time.Time{}, err
	}
	minute, err := parseDMTFField(s[10:12], 0, "minute")
	if err != nil {
		return time.Time{}, err
	}
	sec, err := parseDMTFField(s[12:14], 0, "second")
	if err != nil {
		return time.Time{}, err
	}
	micro, err := parseDMTFField(s[15:21], 0, "microsecond")
	if err != nil {
		return time.Time{}, err
	}
	offsetMin, err := parseDMTFField(s[22:25], 0, "utc offset")
	if err != nil {
		return time.Time{}, err
	}
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}, fmt.Errorf("out-of-range DMTF datetime %q", s)
	}

	loc := time.UTC
	if offsetMin != 0 {
		offsetSec := offsetMin * secondsPerMinute
		if s[21] == '-' {
			offsetSec = -offsetSec
		}
		loc = time.FixedZone("", offsetSec)
	}
	t := time.Date(year, time.Month(month), day, hour, minute, sec, micro*1000, loc)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return time.Time{}, fmt.Errorf("invalid calendar date in DMTF datetime %q", s)
	}
	return t, nil
}

func parseDMTFField(field string, wildcardDefault int, label string) (int, error) {
	if isAllStars(field) {
		return wildcardDefault, nil
	}
	normalized := strings.ReplaceAll(field, "*", "0")
	v, err := strconv.Atoi(normalized)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid DMTF %s %q", label, field)
	}
	return v, nil
}

func isAllStars(s string) bool {
	for i := range len(s) {
		if s[i] != '*' {
			return false
		}
	}
	return len(s) > 0
}

// ParseCIMInterval parses a CIM_Interval value in either ISO 8601 duration
// format (e.g. "P2DT3H4M5.5S") or DMTF DSP0004 interval format
// ("ddddddddHHMMSS.mmmmmm:000").
func ParseCIMInterval(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty CIM interval")
	}
	if len(s) == dmtfTimestampLen && s[14] == '.' && s[21] == ':' {
		return parseDMTFInterval(s)
	}
	if strings.HasPrefix(s, "P") {
		return parseISO8601Interval(s)
	}
	return 0, fmt.Errorf("unsupported CIM interval %q", raw)
}

func parseDMTFInterval(s string) (time.Duration, error) {
	days, err := parseDMTFField(s[0:8], 0, "days")
	if err != nil {
		return 0, err
	}
	hours, err := parseDMTFField(s[8:10], 0, "hours")
	if err != nil {
		return 0, err
	}
	mins, err := parseDMTFField(s[10:12], 0, "minutes")
	if err != nil {
		return 0, err
	}
	secs, err := parseDMTFField(s[12:14], 0, "seconds")
	if err != nil {
		return 0, err
	}
	micro, err := parseDMTFField(s[15:21], 0, "microseconds")
	if err != nil {
		return 0, err
	}
	total := time.Duration(days)*hoursPerDay*time.Hour +
		time.Duration(hours)*time.Hour +
		time.Duration(mins)*time.Minute +
		time.Duration(secs)*time.Second +
		time.Duration(micro)*time.Microsecond
	return total, nil
}

func parseISO8601Interval(s string) (time.Duration, error) {
	rest := s[1:]
	if rest == "" {
		return 0, fmt.Errorf("invalid ISO 8601 interval %q", s)
	}
	datePart, timePart, hasTime := strings.Cut(rest, "T")
	var total time.Duration
	if datePart != "" {
		d, err := parseISODateDuration(datePart, s)
		if err != nil {
			return 0, err
		}
		total += d
	}
	if hasTime {
		d, err := parseISOTimeDuration(timePart, s)
		if err != nil {
			return 0, err
		}
		total += d
	}
	return total, nil
}

func parseISODateDuration(datePart, orig string) (time.Duration, error) {
	daysStr, ok := strings.CutSuffix(datePart, "D")
	if !ok {
		return 0, fmt.Errorf("unsupported ISO 8601 interval date component %q", orig)
	}
	days, err := strconv.ParseFloat(daysStr, 64)
	if err != nil || days < 0 {
		return 0, fmt.Errorf("invalid ISO 8601 interval %q", orig)
	}
	return time.Duration(days * float64(hoursPerDay*time.Hour)), nil
}

func parseISOTimeDuration(timePart, orig string) (time.Duration, error) {
	if timePart == "" {
		return 0, fmt.Errorf("invalid ISO 8601 interval %q", orig)
	}
	var total time.Duration
	numStart := 0
	for i := range len(timePart) {
		switch timePart[i] {
		case 'H', 'M', 'S':
			val, err := strconv.ParseFloat(timePart[numStart:i], 64)
			if err != nil || val < 0 {
				return 0, fmt.Errorf("invalid ISO 8601 interval %q", orig)
			}
			total += isoTimeUnit(timePart[i], val)
			numStart = i + 1
		}
	}
	if numStart != len(timePart) {
		return 0, fmt.Errorf("invalid ISO 8601 interval %q", orig)
	}
	return total, nil
}

func isoTimeUnit(unit byte, val float64) time.Duration {
	switch unit {
	case 'H':
		return time.Duration(val * float64(time.Hour))
	case 'M':
		return time.Duration(val * float64(time.Minute))
	default:
		return time.Duration(val * float64(time.Second))
	}
}
