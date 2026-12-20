package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMisplacedAdminCommand(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", nil, ""},
		{"command first", []string{"rekey", "--outdated"}, ""},
		{"server flags only", []string{"-config", "/etc/le-cert-server/config.yaml"}, ""},
		{"command after a flag", []string{"-config", "/etc/le-cert-server/config.yaml", "rekey", "--outdated"}, "rekey"},
		{"command after another word", []string{"run", "rollover-account-key"}, "rollover-account-key"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, misplacedAdminCommand(tc.args))
		})
	}
}
