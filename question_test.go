package main

import (
	"os"
	"testing"
)

func TestGetQuestionIDNA(t *testing.T) {
	oldArgs := os.Args
	t.Cleanup(func() {
		os.Args = oldArgs
	})
	t.Setenv("RRTYPE", "")
	t.Setenv("CLASS", "")

	tests := []struct {
		domain string
		want   string
	}{
		{"пример.рф", "xn--e1afmkfd.xn--p1ai."},
		{"MÜNCHEN.DE", "xn--mnchen-3ya.de."},
		{"example.org", "example.org."},
		{"_dmarc.example.org", "_dmarc.example.org."},
	}

	for _, tc := range tests {
		t.Run(tc.domain, func(t *testing.T) {
			os.Args = []string{"dnslookup", tc.domain}
			q := getQuestion()
			if q.Name != tc.want {
				t.Errorf("got %q, want %q", q.Name, tc.want)
			}
		})
	}
}
