package config

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSkipAWSAccountsFromPolicy(t *testing.T) {
	var p Policy
	body := `{"skip_aws_accounts": ["111122223333", " 052310077262 ", "111122223333",
		"12345", "abcdefghijkl", "1234567890123", ""]}`
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	c := &Config{policy: p}
	got := c.SkipAWSAccounts()
	want := []string{"111122223333", "052310077262"}
	if !slices.Equal(got, want) {
		t.Fatalf("SkipAWSAccounts() = %v, want %v (12-digit IDs only, trimmed, deduplicated)", got, want)
	}
	got[0] = "mutated"
	if c.SkipAWSAccounts()[0] != "111122223333" {
		t.Fatal("SkipAWSAccounts must return a copy")
	}
}

func TestSkipAWSAccountsAbsentIsEmpty(t *testing.T) {
	if got := Load().SkipAWSAccounts(); len(got) != 0 {
		t.Fatalf("default policy skips %v, want none", got)
	}
}
