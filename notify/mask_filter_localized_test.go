package notify

import (
	"errors"
	"strings"
	"testing"
)

// F4 ⑥: pins that the user-facing messages of mask.go and filter.go (the validation errors that
// server/notify_api.go returns as writeErr(400) when a channel config is saved or updated) are English
// and contain no Chinese characters. channel.go has no user-facing messages (all comments), so it is not
// covered here. hasHan and assertEnglish are defined in notify_localized_test.go.

// TestFilterValidateEnglish checks the validation error for a bad min_severity. This error is exposed as a
// 400 on the save and update paths (server/notify_api.go:264 and :369).
func TestFilterValidateEnglish(t *testing.T) {
	err := Filter{MinSeverity: "hgih"}.Validate()
	if err == nil {
		t.Fatal("an invalid minimum severity produced no error")
	}
	assertEnglish(t, "Filter.Validate", err.Error())
	// low/medium/high/critical are config enum values and must remain verbatim.
	for _, tok := range []string{"low", "medium", "high", "critical"} {
		if !strings.Contains(err.Error(), tok) {
			t.Errorf("severity token %q disappeared: %q", tok, err.Error())
		}
	}
	// A valid value and an empty value must both pass.
	if err := (Filter{MinSeverity: "high"}).Validate(); err != nil {
		t.Errorf("high is valid but produced an error: %v", err)
	}
	if err := (Filter{}).Validate(); err != nil {
		t.Errorf("an empty minimum severity is valid but produced an error: %v", err)
	}
}

// TestPrepareConfigUpdateUnknownKindEnglish checks the error for updating a config with an unregistered
// channel type (server/notify_api.go:326 returns it as 400).
func TestPrepareConfigUpdateUnknownKindEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("definitely-not-a-channel", map[string]any{}, map[string]any{})
	if err == nil {
		t.Fatal("an unregistered channel type produced no error")
	}
	assertEnglish(t, "PrepareConfigUpdate unknown kind", err.Error())
}

// TestDestinationChangedErrorEnglish triggers ErrDestinationChangedWithoutCredentials through the real path:
// a PATCH that changes only the webhook destination (url) and says nothing about the credentials (headers).
// The server returns this as 400.
func TestDestinationChangedErrorEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("webhook",
		map[string]any{
			"url":     "https://old.example.com/hook",
			"headers": map[string]any{"Authorization": "Bearer real-token"},
		},
		map[string]any{"url": "https://attacker.example.com/hook"},
	)
	if err == nil {
		t.Fatal("the destination changed without restating credentials, but no error was produced")
	}
	var de *ErrDestinationChangedWithoutCredentials
	if !errors.As(err, &de) {
		t.Fatalf("unexpected error type: %T", err)
	}
	assertEnglish(t, "ErrDestinationChangedWithoutCredentials", err.Error())
	// The changed destination key and the missing credential key names are config field names and must appear verbatim.
	if !strings.Contains(err.Error(), "url") || !strings.Contains(err.Error(), "headers") {
		t.Errorf("field key names are missing: %q", err.Error())
	}
}

// TestRejectMaskedInContainersEnglish triggers the rejection of a masked sentinel embedded inside a struct,
// through the real path: a PATCH that places the masked sentinel value inside headers (an object and a credential field).
func TestRejectMaskedInContainersEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("webhook",
		map[string]any{},
		map[string]any{"headers": map[string]any{"Authorization": MaskedPrefix + ":…abc123"}},
	)
	if err == nil {
		t.Fatal("a masked sentinel was embedded inside a struct, but no error was produced")
	}
	assertEnglish(t, "rejectMaskedInContainers", err.Error())
	// The sentinel literal (__masked__) is shown in the message so the operator can see which value is the problem.
	if !strings.Contains(err.Error(), MaskedPrefix) {
		t.Errorf("the masked sentinel is missing from the message: %q", err.Error())
	}
}
