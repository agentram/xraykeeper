package cli

import (
	"strings"
)

func requiredFlagValue(name string, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", usagef("%s is required", name)
	}
	return trimmed, nil
}
