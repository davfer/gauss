package engine

import (
	"path"
	"strings"
)

// MatchPattern checks if target matches a pattern supporting wildcard '*' matching.
// Examples:
// - "*" matches anything
// - "auth:*" matches "auth:Create:User"
// - "hri:home:sensor/*" matches "hri:home:sensor/temperature"
func MatchPattern(pattern, target string) bool {
	if pattern == "*" || pattern == target {
		return true
	}

	// Suffix wildcard: "auth:*"
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(target, prefix) {
			return true
		}
	}

	// Prefix wildcard: "*:read"
	if strings.HasPrefix(pattern, "*") {
		suffix := strings.TrimPrefix(pattern, "*")
		if strings.HasSuffix(target, suffix) {
			return true
		}
	}

	// Path / Glob match using path.Match
	matched, err := path.Match(pattern, target)
	if err == nil && matched {
		return true
	}

	// Segment matching for colon-delimited or slash-delimited actions/resources
	patternParts := splitDelimiters(pattern)
	targetParts := splitDelimiters(target)

	return matchSegments(patternParts, targetParts)
}

func splitDelimiters(s string) []string {
	var parts []string
	var current strings.Builder
	for _, r := range s {
		if r == ':' || r == '/' {
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
		} else {
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}
	return parts
}

func matchSegments(pattern, target []string) bool {
	pIdx, tIdx := 0, 0
	for pIdx < len(pattern) && tIdx < len(target) {
		p := pattern[pIdx]
		t := target[tIdx]

		if p == "**" {
			// ** matches remaining segments
			return true
		}
		if p == "*" || p == t {
			pIdx++
			tIdx++
			continue
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(t, strings.TrimSuffix(p, "*")) {
			pIdx++
			tIdx++
			continue
		}
		return false
	}

	// If pattern ended with wildcard, it may cover remaining target
	if pIdx < len(pattern) && pattern[pIdx] == "*" && tIdx == len(target) {
		pIdx++
	}

	return pIdx == len(pattern) && tIdx == len(target)
}
