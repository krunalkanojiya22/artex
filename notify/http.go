package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets decides whether messages may be delivered to loopback or link-local addresses.
//
// Denied by default. These address ranges are not where IM bots or public mail servers live, and what they can reach is sensitive:
// the management port of another service on the same machine, and the cloud metadata endpoint
// (169.254.169.254, which can expose instance credentials). The delivery address is configured by an administrator, but a management session
// hijacked by XSS/CSRF, or a second person sharing the same JWT, could change the config to read the response back
// — doJSON writes the first 200 bytes of 4xx/5xx response bodies into last_error, and the delivery history API
// echoes it, which is a half-blind read primitive.
//
// However, a "local SMTP relay" (postfix on 127.0.0.1:25) is a common setup for self-hosted mail, and a blanket ban would block it.
// So an explicit escape hatch is provided instead of a hard-coded allowance:
// setting ARTEX_NOTIFY_ALLOW_LOCAL=1 permits it.
//
// It is exported as AllowLocalTargetsEnv so tests can turn it on explicitly: test cases in this package and the server package
// heavily use httptest fake receivers on 127.0.0.1, and without enabling it they would all be blocked by the guard.
const AllowLocalTargetsEnv = "ARTEX_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether the target IP falls in an address range that is "denied for delivery by default".
//
// Only loopback, link-local (including the cloud metadata address 169.254.169.254), unspecified, and multicast are rejected.
// **RFC1918 private networks are not rejected**: self-hosted Mattermost / SMTP relays on the intranet are a very common legitimate setup,
// and blocking them too would make the feature unusable in real deployments. This trade-off is deliberate:
// the guard must block truly sensitive targets without breaking normal deployments.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 (::ffff:127.0.0.1) must be unmapped to IPv4 before checking, or the check is bypassed.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial is the Control hook of the http.Transport dialer. It checks the target address at **connection time**.
//
// Why this runs at dial time instead of only validating when the config is saved: this is the point where it actually takes effect.
// It covers two cases that bypass config validation: DNS rebinding (resolving to a public IP at validation time,
// but to an internal address at connect time) and redirects (although cross-host redirects are already refused, a same-host redirect
// could still point the path somewhere else).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot resolve the target address: %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("not sending to the local or link-local address %s (to send to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport adds only a dial guard on top of the default Transport.
// It uses Clone to keep all of the default tuning (connection pool, HTTP/2, timeouts, proxy, etc.),
// so that adding one check does not change any other behavior.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	clone := t.Clone()
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient is the client shared by all channel deliveries.
//
// Deliberately does **not** reuse the project's global outbound proxy (GlobalProxy on the server side): that proxy is for penetration-target
// traffic and is often an unstable tunnel, and notification availability should not be hostage to the target network's instability.
// IM pushes connect directly. The timeout is 15 seconds; a peer slower than that is effectively already in a failure state.
//
// Cross-host redirects are refused: this feature's delivery addresses are all "one fixed endpoint" shapes and normally never
// redirect to another host; and these providers' credentials (DingTalk's access_token, WeCom's key, Telegram's
// bot token) **are in the URL**, so following a cross-host redirect would hand the credentials to the redirect target. Same-host
// redirects (such as adding a trailing slash) are still allowed.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("redirects to another host are not allowed (%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit caps how much of the response body is read. A misbehaving peer may send back very large content, while we only need
// the error code and a short error description to show in the delivery history.
const respBodyLimit = 8 << 10

// doJSON sends one request and returns the response body (length-limited).
//
// When payload is nil, an empty body is sent (for GET or for cases where the platform does not require a body).
// Key/value pairs in headers are appended as they are, for the custom headers of the generic webhook.
//
// Error classification is this function's core job: network-level failures and 5xx/408/429 are classified as "retryable",
// and the remaining 4xx as "permanent failure" — retrying a 403 would just write the same error into the logs three times.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// A serialization failure is a local bug (a config field has the wrong type); retrying will not help.
			return nil, Permanent(fmt.Errorf("failed to build the request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// The URL is invalid — most likely the user entered the wrong address, a permanent failure.
		// Here too, err must not be passed through: url.Parse's error text contains the full address.
		return nil, Permanent(fmt.Errorf("the request address is invalid: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// Connection refused, DNS failure, timeout — usually transient failures, left to backoff retry.
		//
		// Error text must be redacted before it leaves this function. Reason: http.Client.Do returns a *url.Error,
		// whose Error() is `Op "full URL": underlying error`, and the credentials of these providers **are in the URL**
		// (DingTalk access_token, WeCom key, Feishu hook id, Telegram /bot<token>/).
		// Without redaction, the credentials would flow through this error string into four places: last_error in notification_deliveries
		// (stored in plaintext), the response of the delivery history API (**bypassing the channel config mask**),
		// server logs, and the 502 text returned to the frontend by the test-send endpoint.
		return nil, fmt.Errorf("the request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("failed to read the response: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429 (rate limit) and 408 (timeout) are worth retrying; other 4xx are configuration or permission problems, so retrying is pointless.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("the remote server rate-limited the request or responded slowly (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("the remote server returned an error (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("the remote server rejected the request (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet compresses the response body into one short line for error messages. Responses may contain newlines and lots of whitespace,
// and putting them directly into last_error would break the layout of the delivery history page.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget reduces the delivery address to "scheme://host/…" for error messages.
//
// This is the only address-redaction rule in this package, and it is deliberately **blunt**: everything except the scheme and host
// is dropped. The reason is that there is no "general and safe" way to tell which part of a URL is a credential:
//
//	DingTalk   credential in query      /robot/send?access_token=xxx
//	WeCom   credential in query      /cgi-bin/webhook/send?key=xxx
//	Feishu   credential in the **final path segment** /open-apis/bot/v2/hook/<hook_id>
//	Telegram credential in the **middle path segment** /bot<token>/sendMessage
//
// Keeping only the "useful part" would require per-channel patches, and missing any one provider would be a credential leak.
// Keeping the host is already enough for troubleshooting (DNS resolution failure, unreachable, or a bad certificate can all be located),
// and which bot it is can be recognized from the masked-tail hint in the channel config.
//
// On parse failure, return a fixed placeholder — never echo the raw string back.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(address cannot be parsed)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError strips the address from a transport-layer error, keeping only the underlying cause.
//
// *url.Error's structure is {Op, URL, Err}, and Error() prints the URL along with it.
// Here the Err field is read explicitly, bypassing its Error() — this is more reliable than doing string replacement afterwards,
// because replacement has to correctly handle all the URL-encoded/escaped variants and is easy to miss.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	// Errors that are not *url.Error (such as errors returned by the redirect policy) may also carry an address, so they all go through redaction.
	return redactURLsInText(err.Error())
}

// redactURLsInText replaces http(s) addresses appearing in a block of text with their redacted form.
//
// Used as a fallback for errors that have no structured fields (redirect policy errors, custom errors from third-party libraries).
// It recognizes only the http/https prefixes and splits on whitespace and quotes — addresses never contain these kinds of characters.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
