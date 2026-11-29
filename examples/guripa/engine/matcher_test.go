package engine

import "testing"

func TestMatchPattern(t *testing.T) {
	tests := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"*", "anything", true},
		{"auth:Create:User", "auth:Create:User", true},
		{"auth:Create:User", "auth:Read:User", false},
		{"auth:*", "auth:Create:User", true},
		{"auth:*", "api:Create:User", false},
		{"*:User", "auth:Create:User", true},
		{"hri:home:sensor/*", "hri:home:sensor/temp", true},
		{"hri:home:sensor/*", "hri:home:actuator/light", false},
		{"documents/*/view", "documents/123/view", true},
		{"documents/*/view", "documents/123/edit", false},
	}

	for _, tt := range tests {
		got := MatchPattern(tt.pattern, tt.target)
		if got != tt.want {
			t.Errorf("MatchPattern(%q, %q) = %v; want %v", tt.pattern, tt.target, got, tt.want)
		}
	}
}
