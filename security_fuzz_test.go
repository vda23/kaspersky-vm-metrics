package main

import (
	"encoding/json"
	"testing"
)

// Exercise the SIEM configuration parser without opening network connections.
func FuzzDestination(f *testing.F) {
	f.Add(`{"enabled":true,"host":"127.0.0.1","port":5144,"protocol":"tcp"}`)
	f.Add(`{"enabled":false}`)
	f.Fuzz(func(t *testing.T, input string) {
		var raw fields
		if err := json.Unmarshal([]byte(input), &raw); err != nil {
			return
		}
		d, code := destinationFrom(raw)
		if code == "" && (d.Port < 1 || d.Port > 65535 ||
			(d.Protocol != "tcp" && d.Protocol != "udp") || (d.Enabled && d.Host == "")) {
			t.Fatal("invalid configuration accepted")
		}
	})
}
