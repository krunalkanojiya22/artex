package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel is the adapter for one notification channel. Implementations must be **stateless**: the same instance is reused concurrently
// by multiple channel configs, and credentials are always passed in through the cfg parameter.
type Channel interface {
	// Kind returns the channel type identifier; it must match the registry key.
	Kind() string
	// Validate is called when the config is saved, to check required fields and formats. The returned error is shown directly to
	// the person configuring, so the message must say "which field is missing" rather than a vague "invalid config".
	Validate(cfg map[string]any) error
	// Send delivers one message and returns the **number of entries actually delivered** and an error.
	//
	// Why the count is returned: every platform has a message length limit, and a digest that does not fit the whole batch is truncated.
	// If the caller unconditionally marked the whole batch as delivered, the truncated entries would simply disappear — invisible in the message,
	// and shown as successful in the delivery history, with nothing to reveal that the finding was never sent. With kept returned,
	// the caller marks only the first kept entries, and the rest wait for the next batch.
	//
	// A returned error means the delivery failed; *PermanentError means it should not be retried.
	// kept is meaningless on failure, and the caller should ignore it.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin returns the channel's officially recommended per-minute delivery limit, used as the default rate limit
	// when a new channel instance is created. Returning 0 means no known limit.
	DefaultRatePerMin() int
	// SecretKeys returns the key names in this channel's config that are credentials. When the API echoes config back, the values of these keys are masked,
	// and on update, receiving a masked value keeps the original value in the database. Only the implementation knows which fields are credentials
	// (a WeCom webhook URL is entirely a credential, while DingTalk's is only the secret within it),
	// so this knowledge must come from the channel and cannot be guessed by higher layers.
	SecretKeys() []string
	// DestinationKeys returns the key names in this channel's config that determine "where messages are sent".
	//
	// Like SecretKeys, this is security-relevant: the destination address and the credentials are two independent fields.
	// If "change only the address and keep the credentials as they are" were allowed, anyone who could edit the channel config could send the real credentials
	// stored in the database to a server they control, and the masking of the channel config would lose all meaning.
	// See PrepareConfigUpdate for details.
	DestinationKeys() []string
}

// registry is the channel registry. An explicit literal is used deliberately instead of init() self-registration: this way "which channels exist"
// can be seen in one place, and a newly added channel that is missed shows up at compile time rather than through runtime side effects.
var registry = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// Get returns the channel implementation for a type.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind reports whether kind is a supported channel type.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds returns all supported channel types, sorted lexicographically (so the UI dropdown displays them stably).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError marks a delivery failure that should not be retried: credential errors, target rejection, an invalid request body, etc.
// Retrying only makes sense for transient failures (network blips, rate limits, peer 5xx); retrying a permanent failure with backoff
// will never succeed and buries the real error in the retry logs.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent marks err as a permanent failure. It returns nil when err is nil,
// so it can be written as `return Permanent(someCheck())`.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent reports whether the err chain carries a permanent-failure marker.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- config-reading helpers ----
//
// Channel config comes from a JSONB column in the database; after encoding/json deserialization it is map[string]any,
// with numbers always float64 and arrays []any. The helpers below unify this conversion layer and tolerate type deviations
// caused by users leaving fields blank in the UI (such as entering a port as a string).

// cfgString reads a string config item, always trimming leading and trailing whitespace — values pasted from web forms often carry it.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt reads an integer config item, accepting both float64 (the JSON default) and string sources.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool reads a boolean config item, accepting the strings "true"/"1".
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings reads a string-array config item, automatically trimming whitespace and dropping empty strings.
func cfgStrings(cfg map[string]any, key string) []string {
	raw, ok := cfg[key].([]any)
	if !ok {
		// A single string is also accepted, to make form submissions with only one value easier.
		if s := cfgString(cfg, key); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cfgMap reads a string-map config item (such as custom HTTP headers), trimming whitespace from keys and values and dropping empty keys.
func cfgMap(cfg map[string]any, key string) map[string]string {
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		out[k] = s
	}
	return out
}
