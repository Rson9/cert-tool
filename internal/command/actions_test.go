package command

import "testing"

func TestCertExpiry(t *testing.T) {
	got := certExpiry("Jan  2 15:04:05 2006 GMT")
	if got == nil {
		t.Fatal("certExpiry failed to parse a valid OpenSSL date")
	}
	if got.Day() != 2 || got.Year() != 2006 {
		t.Errorf("certExpiry parsed wrong date: %v", got)
	}
	if certExpiry("not a date") != nil {
		t.Error("certExpiry should return nil for garbage input")
	}
}
