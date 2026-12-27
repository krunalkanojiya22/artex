package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dingTalkChannel implements the DingTalk custom bot.
//
// Platform traits (these drive the implementation choices here):
//   - A single bot is limited to 20 messages/minute; excess messages are silently dropped (HTTP may still return 200),
//     so rate limiting must be done on the client; see DefaultRatePerMin.
//   - One of three security settings: signing / custom keyword / IP allowlist. Signing is the only option that does not depend
//     on message content, so only signing is supported (a bare webhook with none of the three enabled is also supported).
//   - Both success and failure return HTTP 200; distinguish them by errcode in the body — not checking errcode
//     would record failed deliveries as successes.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// The DingTalk webhook address carries an access_token, which is itself a credential, so it is masked as a whole.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// The destination is the DingTalk webhook address itself; changing the address requires restating the signing secret for the new address.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("the Webhook address is missing")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("the Webhook address is invalid: %w", err)
	}
	return nil
}

// Send delivers one message. For a single entry with a link back, it uses ActionCard (with a button); otherwise markdown.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	// The DingTalk markdown body has no explicit byte limit, but a cap is still applied to prevent evidence fields from bloating abnormally.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "View details",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// DingTalk hides business errors inside 200 responses.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse the DingTalk response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000 means signature verification failed and 310000 means the keyword did not match — both are configuration errors,
		// retrying will not fix them.
		return 0, Permanent(fmt.Errorf("DingTalk returned an error (%d): %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL appends the timestamp and sign parameters to the webhook according to the official signing rules.
//
// Rule: the string to sign = timestamp + "\n" + secret, and the HMAC-SHA256 **key is also the secret**,
// the result is base64-encoded and then URL-encoded. The timestamp is in milliseconds. When the secret is empty it is returned as-is,
// so that bots without signing enabled are supported.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// Do not pass err through: url.Parse's error text includes the full address (with access_token).
		return "", fmt.Errorf("failed to parse the Webhook address: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL checks that the address is usable and the protocol is supported, and judges internal-network status for literal IP targets.
//
// Two points to note:
//
//  1. **Error messages must be redacted.** url.Parse itself returns *url.Error, whose Error() includes
//     the **full raw address**, and these providers' addresses embed credentials (DingTalk access_token,
//     WeCom key, Telegram bot token, Feishu hook id). This used to `return err` directly,
//     so the "invalid address format" error carried the credential out, flowing into the test endpoint's 400 response,
//     each delivery's last_error stored in the database, server logs, and the delivery history API.
//
//  2. **Literal IPs are judged as internal directly**; domain names are left to the dial stage (blockInternalDial is the final
//     enforcement point, and also covers DNS rebinding). Doing it here once gives feedback at config-save time,
//     instead of waiting for the first delivery to fail.
//
// Restricting the protocol is defensive: schemes such as file:/// or gopher:// would make http.Client behave unexpectedly
// (although the scheme check already blocks them, there is no reason to open this surface).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("cannot parse the address (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http or https is supported. Received: %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("the host name is missing")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("not sending to the local or link-local address %s (to send to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}
