package db

import "testing"

func TestSameCredentialID(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"AAAA", "AAAA", true},
		{"AAAA=", "AAAA", true},
		{"AQI=", "AQI", true},
		{"AAAA", "AAAB", false},
		{"!", "!", false},
		{"", "", false},
	}
	for _, c := range cases {
		if got := SameCredentialID(c.a, c.b); got != c.want {
			t.Errorf("%q %q: got %v", c.a, c.b, got)
		}
	}
}
