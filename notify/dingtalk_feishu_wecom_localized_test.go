package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// asciiStatusChangeItem builds a status-change item with no CJK characters (pure ASCII).
// If a label regresses to Chinese, the render output gains CJK characters; because the data has zero CJK,
// the "zero CJK in the whole output" assertion catches label regressions exactly.
func asciiStatusChangeItem() Item {
	return Item{
		FindingID:  7,
		Name:       "login-flaw",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "SQL injection via q param",
		Assets:     []string{"a.example.com"},
		DetailURL:  "https://platform.example/finding/7",
		FromStatus: "pending",
		ToStatus:   "fixed",
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("failed to serialize card: %v", err)
	}
	return string(b)
}

// TestFeishuItemLinesEnglish checks that the Feishu card single-item body field labels
// (status change, type, asset, overview) are English and match the markdown.go labels character for character.
// feishu.go uses its own copy of these labels (not the shared markdown function), so this pin catches
// a Feishu-only regression independently of the shared-function tests.
func TestFeishuItemLinesEnglish(t *testing.T) {
	useEnglishLabels(t)
	got := feishuItemLines(asciiStatusChangeItem())
	assertEnglish(t, "feishuItemLines", got)
	for _, want := range []string{
		"**Status change**: Pending → Fixed",
		"**Type**: SQLi",
		"**Asset**: a.example.com",
		"**Overview**: SQL injection via q param",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Feishu single-item body must contain %q:\n%s", want, got)
		}
	}
}

// TestFeishuCardButtonsEnglish checks that the Feishu card button labels (View details / View all on the platform)
// are English, and that the whole card contains no CJK characters (based on ASCII data).
func TestFeishuCardButtonsEnglish(t *testing.T) {
	useEnglishLabels(t)
	// Single item: the "View details" button (when DetailURL is set).
	single, _ := feishuCard(Message{Items: []Item{asciiStatusChangeItem()}})
	singleJSON := mustJSON(t, single)
	if hasHan(singleJSON) {
		t.Errorf("single-item Feishu card still contains Chinese characters:\n%s", singleJSON)
	}
	if !strings.Contains(singleJSON, "View details") {
		t.Errorf("single-item Feishu card must have a 'View details' button:\n%s", singleJSON)
	}

	// Batch: the "View all on the platform" button (when HomeURL is set).
	batch, _ := feishuCard(Message{Batch: true, HomeURL: "https://platform.example", Items: hanFreeItems(2)})
	batchJSON := mustJSON(t, batch)
	if hasHan(batchJSON) {
		t.Errorf("batch Feishu card still contains Chinese characters:\n%s", batchJSON)
	}
	if !strings.Contains(batchJSON, "View all on the platform") {
		t.Errorf("batch Feishu card must have a 'View all on the platform' button:\n%s", batchJSON)
	}
}

// TestDingTalkActionCardButtonEnglish checks, through the real Send path (fake receiver), that the
// DingTalk ActionCard "View details" button (singleTitle) is English.
func TestDingTalkActionCardButtonEnglish(t *testing.T) {
	useEnglishLabels(t)
	var singleTitle string
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(_ *testing.T, body map[string]any, _ *http.Request) {
		card, _ := body["actionCard"].(map[string]any)
		singleTitle, _ = card["singleTitle"].(string)
	})
	m := Message{Items: []Item{asciiStatusChangeItem()}}
	if _, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, m); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if singleTitle != "View details" {
		t.Errorf("DingTalk ActionCard singleTitle must be 'View details', got %q", singleTitle)
	}
}

// TestChinaPlatformValidateEnglish checks that the DingTalk, Feishu, and WeCom config validation errors are English
// and keep the "Webhook" wording (these errors are shown to the user by the save and test APIs).
func TestChinaPlatformValidateEnglish(t *testing.T) {
	for _, kind := range []string{KindDingTalk, KindFeishu, KindWeCom} {
		ch, ok := Get(kind)
		if !ok {
			t.Fatalf("%s channel is not registered", kind)
		}

		// Empty config: "the Webhook address is missing"
		missing := ch.Validate(map[string]any{})
		if missing == nil {
			t.Fatalf("%s: an empty config must fail validation", kind)
		}
		assertEnglish(t, kind+" missing", missing.Error())
		if !strings.Contains(missing.Error(), "Webhook") || !strings.Contains(missing.Error(), "missing") {
			t.Errorf("%s: missing-field error must be 'the Webhook address is missing', got %q", kind, missing)
		}

		// Invalid address (ftp): "the Webhook address is invalid: …"
		bad := ch.Validate(map[string]any{"webhook": "ftp://x"})
		if bad == nil {
			t.Fatalf("%s: an ftp address must fail validation", kind)
		}
		if hasHan(bad.Error()) {
			t.Errorf("%s: invalid-address error still contains Chinese characters: %q", kind, bad)
		}
		if !strings.Contains(bad.Error(), "the Webhook address is invalid") {
			t.Errorf("%s: invalid-address error must start with 'the Webhook address is invalid', got %q", kind, bad)
		}
	}
}

// TestChinaPlatformSendErrorsEnglish checks that the send-failure reasons for DingTalk, Feishu, and WeCom
// are recorded in English in the delivery history (last_error). Platform names match the UI channel labels
// (DingTalk / Feishu / WeCom). Server errmsg values are ASCII, so a Chinese error would mean a skeleton
// phrase regressed to Chinese.
func TestChinaPlatformSendErrorsEnglish(t *testing.T) {
	// Business error codes (HTTP 200 + errcode/code != 0 in the body).
	bizCases := []struct {
		kind     string
		resp     string
		wantSubs []string
	}{
		{KindDingTalk, `{"errcode":310000,"errmsg":"keyword not matched"}`, []string{"DingTalk returned an error", "310000"}},
		{KindFeishu, `{"code":19021,"msg":"sign error"}`, []string{"Feishu returned an error", "19021"}},
		{KindWeCom, `{"errcode":45009,"errmsg":"freq out of limit"}`, []string{"WeCom request was rate-limited", "45009"}},
		{KindWeCom, `{"errcode":93000,"errmsg":"invalid webhook"}`, []string{"WeCom returned an error", "93000"}},
	}
	for _, tc := range bizCases {
		srv := capturePost(t, tc.resp, nil)
		ch, ok := Get(tc.kind)
		if !ok {
			t.Fatalf("%s channel is not registered", tc.kind)
		}
		_, err := ch.Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
		if err == nil {
			t.Fatalf("%s: response %s must be an error", tc.kind, tc.resp)
		}
		if hasHan(err.Error()) {
			t.Errorf("%s: send error still contains Chinese characters: %q", tc.kind, err)
		}
		for _, sub := range tc.wantSubs {
			if !strings.Contains(err.Error(), sub) {
				t.Errorf("%s: send error must contain %q, got %q", tc.kind, sub, err)
			}
		}
	}

	// Parse-failure path for a non-JSON response: "<platform> response could not be parsed".
	parseCases := []struct {
		kind     string
		platform string
	}{
		{KindDingTalk, "DingTalk"},
		{KindFeishu, "Feishu"},
		{KindWeCom, "WeCom"},
	}
	for _, pc := range parseCases {
		srv := capturePost(t, `not-json`, nil)
		ch, ok := Get(pc.kind)
		if !ok {
			t.Fatalf("%s channel is not registered", pc.kind)
		}
		_, err := ch.Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
		if err == nil {
			t.Fatalf("%s: a non-JSON response must be an error", pc.kind)
		}
		want := "failed to parse the " + pc.platform + " response"
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: parse-failure error must contain %q, got %q", pc.kind, want, err)
		}
	}
}
