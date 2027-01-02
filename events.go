package ranteapps

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Lifecycle events: the Security Event Tokens (RFC 8417, signed with ES256) Rante sends to an app's event endpoint, as
// described in docs/events.md of github.com/rante-corporation/rante-apps-sdk. The answers follow RFC 8935.

const (
	// DefaultEventsJWKSURL is where Rante publishes the keys that sign lifecycle events.
	DefaultEventsJWKSURL = "https://api.rante.com/api/v1/app-events/keys"
	// DefaultEventsIssuer is the iss of every lifecycle event.
	DefaultEventsIssuer = "https://api.rante.com/app-events"
	// EventTypePrefix is the prefix of every event type in the events claim; Event.Type is the rest.
	EventTypePrefix = "urn:rante:app-events:"
	// VerifyEventType is the type of the event Rante sends to check an event endpoint; answer it with
	// ChallengeResponse.
	VerifyEventType = "app.events.verify"
	// MaxEventTokenLength is the longest event token accepted, in characters.
	MaxEventTokenLength = 65536

	eventKeysMaxAge   = 10 * time.Minute
	eventKeysCooldown = 30 * time.Second
	maxEventSequence  = 9007199254740991
	maxEventTime      = 253402300799 // 9999-12-31T23:59:59Z
)

var forbiddenEventHeaders = []string{"jku", "x5u", "jwk", "x5c", "crit", "zip"}

// EventError is a refused event, with the RFC 8935 error code to answer with, in a 400 response.
type EventError struct {
	// Err is invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience.
	Err string
	// Description is a short description of the problem, for the sender.
	Description string
	// Cause is the underlying error, if any.
	Cause error
}

func (e *EventError) Error() string { return e.Err + ": " + e.Description }

// Unwrap returns the underlying error, if any.
func (e *EventError) Unwrap() error { return e.Cause }

// Status is the HTTP status to answer with: 400.
func (e *EventError) Status() int { return http.StatusBadRequest }

// Body is the JSON body of the 400 answer: {"err": ..., "description": ...}.
func (e *EventError) Body() map[string]string {
	return map[string]string{"err": e.Err, "description": e.Description}
}

func eventRequest(description string) *EventError {
	return &EventError{Err: "invalid_request", Description: description}
}

// EventConfig holds an event verifier's options. Zero values mean the defaults.
type EventConfig struct {
	// AppID is your app's Application (client) ID: events for another app are refused. Required.
	AppID string
	// JWKSURL defaults to https://api.rante.com/api/v1/app-events/keys. http is accepted for localhost only, for tests.
	JWKSURL string
	// Issuer is the exact iss of every event. Defaults to https://api.rante.com/app-events.
	Issuer string
	// MaxAge is how long after iat an event is accepted. 0 means 300 seconds.
	MaxAge time.Duration
	// ClockSkew is how far in the future an iat is tolerated. 0 means 60 seconds; negative means none.
	ClockSkew time.Duration
	// Timeout of each key fetch. 0 means 5 seconds.
	Timeout time.Duration
	// HTTPClient is used for the key fetches (for proxies or tests). nil means a client of its own.
	HTTPClient *http.Client
	// Now is the clock for iat and the key cache (for tests). nil means time.Now.
	Now func() time.Time
}

// Event is a verified lifecycle event.
type Event struct {
	ID         string         // the event ID (jti): the same on every retry and resend, so use it to skip repeats
	Type       string         // the event type without urn:rante:app-events:, such as app.uninstalled
	TenantID   string         // the customer's tenant (tid), in lower case
	Sequence   int64          // the event's position among the events of this installation (seq); 0 for app.events.*
	IssuedAt   time.Time      // when Rante signed this delivery (iat), in UTC
	OccurredAt time.Time      // when the change happened (toe), in UTC
	Data       map[string]any // the event's data; numbers are json.Number
}

// EventVerifier checks the lifecycle events Rante sends to one app. Create one per app and reuse it: it caches Rante's
// event signing keys (10 minutes; an unknown kid fetches them again at most once every 30 seconds). It is safe for
// concurrent use.
type EventVerifier struct {
	appID     string
	jwksURL   string
	issuer    string
	maxAge    time.Duration
	clockSkew time.Duration
	timeout   time.Duration
	http      *http.Client
	now       func() time.Time

	mu            sync.Mutex
	keys          map[string]*ecdsa.PublicKey
	keysFetchedAt time.Time
	keysTriedAt   time.Time
}

// NewEventVerifier checks the configuration and returns an event verifier. Errors are *Error with code
// invalid_configuration.
func NewEventVerifier(cfg EventConfig) (*EventVerifier, error) {
	if !guidPattern.MatchString(cfg.AppID) {
		return nil, configError("AppID must be your app's Application (client) ID, a GUID.")
	}
	v := &EventVerifier{appID: strings.ToLower(cfg.AppID), jwksURL: cfg.JWKSURL, issuer: cfg.Issuer, http: cfg.HTTPClient, now: cfg.Now}
	if v.jwksURL == "" {
		v.jwksURL = DefaultEventsJWKSURL
	}
	u, err := url.Parse(v.jwksURL)
	if err != nil || u.Host == "" || !(strings.EqualFold(u.Scheme, "https") || (strings.EqualFold(u.Scheme, "http") && isLocal(u.Hostname()))) {
		return nil, configError("JWKSURL must be an https URL (http is accepted only for localhost, for tests).")
	}
	if v.issuer == "" {
		v.issuer = DefaultEventsIssuer
	}
	switch {
	case cfg.MaxAge == 0:
		v.maxAge = 300 * time.Second
	case cfg.MaxAge < time.Second || cfg.MaxAge > 24*time.Hour:
		return nil, configError("MaxAge must be between 1 second and 24 hours.")
	default:
		v.maxAge = cfg.MaxAge
	}
	switch {
	case cfg.ClockSkew == 0:
		v.clockSkew = 60 * time.Second
	case cfg.ClockSkew < 0:
		v.clockSkew = 0
	case cfg.ClockSkew > 10*time.Minute:
		return nil, configError("ClockSkew must be at most 10 minutes.")
	default:
		v.clockSkew = cfg.ClockSkew
	}
	v.timeout = orDefault(cfg.Timeout, 5*time.Second)
	if v.now == nil {
		v.now = time.Now
	}
	if v.http == nil {
		v.http = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return v, nil
}

// AppID is your app ID, in lower case.
func (v *EventVerifier) AppID() string { return v.appID }

// JWKSURL is where the event signing keys are fetched.
func (v *EventVerifier) JWKSURL() string { return v.jwksURL }

// Issuer is the iss every event must carry.
func (v *EventVerifier) Issuer() string { return v.issuer }

// Verify checks the body of an event request (the compact JWS) and returns the event. Errors are *EventError: answer
// them with WriteEventError (400 with {"err","description"}).
func (v *EventVerifier) Verify(ctx context.Context, token string) (*Event, error) {
	if token == "" {
		return nil, eventRequest("The request carries no event.")
	}
	if len(token) > MaxEventTokenLength {
		return nil, eventRequest(fmt.Sprintf("The event is longer than %d characters.", MaxEventTokenLength))
	}
	if !jwtPattern.MatchString(token) {
		return nil, eventRequest("The event is not a JSON Web Token in compact form.")
	}
	parts := strings.Split(token, ".")
	header, ok := eventJSONObject(parts[0])
	if !ok {
		return nil, eventRequest("The event header cannot be read.")
	}
	if typ, _ := header["typ"].(string); !isEventTyp(typ) {
		return nil, eventRequest("The token is not a Security Event Token (typ secevent+jwt).")
	}
	for _, name := range forbiddenEventHeaders {
		if _, present := header[name]; present {
			return nil, eventRequest("The event header may not carry " + name + ".")
		}
	}
	if alg, _ := header["alg"].(string); alg != "ES256" {
		return nil, eventRequest("The event must be signed with ES256 (alg).")
	}
	claims, ok := eventJSONObject(parts[1])
	if !ok {
		return nil, eventRequest("The event claims cannot be read.")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, eventRequest("The event signature cannot be read.")
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, &EventError{Err: "invalid_key", Description: "The event names no signing key (kid)."}
	}
	key, err := v.signingKey(ctx, kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(signature) != 64 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return nil, &EventError{Err: "authentication_failed", Description: "The event signature is not valid."}
	}
	return v.event(claims)
}

func (v *EventVerifier) event(claims map[string]any) (*Event, error) {
	clock := v.now()
	now := float64(clock.Unix()) + float64(clock.Nanosecond())/1e9
	if iss, _ := claims["iss"].(string); iss != v.issuer {
		return nil, &EventError{Err: "invalid_issuer", Description: "The event was not issued by Rante (iss)."}
	}
	if !v.audienceMatches(claims["aud"]) {
		return nil, &EventError{Err: "invalid_audience", Description: "The event is for another app (aud)."}
	}
	iat, ok := number(claims["iat"])
	if !ok {
		return nil, eventRequest("The event has no signing time (iat).")
	}
	if iat > now+v.clockSkew.Seconds() {
		return nil, eventRequest("The event was signed in the future (iat).")
	}
	if now-iat > v.maxAge.Seconds() {
		return nil, eventRequest(fmt.Sprintf("The event was signed more than %d seconds ago (iat).", int64(v.maxAge.Seconds())))
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, eventRequest("The event has no ID (jti).")
	}
	toe, ok := number(claims["toe"])
	if !ok || toe < 0 || toe > maxEventTime {
		return nil, eventRequest("The event has no time of the change (toe).")
	}
	tid, _ := claims["tid"].(string)
	if !guidPattern.MatchString(tid) {
		return nil, eventRequest("The event names no valid tenant (tid).")
	}
	seq, ok := wholeNumber(claims["seq"])
	if !ok || seq < 0 || seq > maxEventSequence {
		return nil, eventRequest("The event has no valid sequence number (seq).")
	}
	events, _ := claims["events"].(map[string]any)
	if len(events) != 1 {
		return nil, eventRequest("The token must carry exactly one event (events).")
	}
	var name string
	var value any
	for k, d := range events {
		name, value = k, d
	}
	if !strings.HasPrefix(name, EventTypePrefix) || len(name) == len(EventTypePrefix) {
		return nil, eventRequest("The event type is not a Rante app event (events).")
	}
	data, ok := value.(map[string]any)
	if !ok {
		return nil, eventRequest("The event data is not a JSON object (events).")
	}
	return &Event{
		ID:         jti,
		Type:       strings.TrimPrefix(name, EventTypePrefix),
		TenantID:   strings.ToLower(tid),
		Sequence:   seq,
		IssuedAt:   unixTime(iat),
		OccurredAt: unixTime(toe),
		Data:       data,
	}, nil
}

func (v *EventVerifier) audienceMatches(aud any) bool {
	switch value := aud.(type) {
	case string:
		return strings.ToLower(value) == v.appID
	case []any:
		for _, item := range value {
			if s, ok := item.(string); ok && strings.ToLower(s) == v.appID {
				return true
			}
		}
	}
	return false
}

// ------------------------------------------------------------------------------------------------ keys

func (v *EventVerifier) signingKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	stale := v.keysFetchedAt.IsZero() || now.Sub(v.keysFetchedAt) >= eventKeysMaxAge
	_, known := v.keys[kid]
	if stale || (!known && (v.keysTriedAt.IsZero() || now.Sub(v.keysTriedAt) >= eventKeysCooldown)) {
		// Keys older than 10 minutes, or an unknown kid (the keys may have rotated) at most every 30 seconds. A failed
		// fetch is invalid_key for this call and keeps the keys (stale ones are fetched again).
		v.keysTriedAt = now
		keys, err := v.fetchKeys(ctx)
		if err != nil {
			return nil, err
		}
		v.keys = keys
		v.keysFetchedAt = now
	}
	key, ok := v.keys[kid]
	if !ok {
		return nil, &EventError{Err: "invalid_key", Description: "No event signing key of Rante has the event's key ID (kid)."}
	}
	return key, nil
}

func (v *EventVerifier) fetchKeys(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, &EventError{Err: "invalid_key", Description: "Rante's event signing keys have an invalid address.", Cause: err}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.http.Do(req)
	if err != nil {
		return nil, &EventError{Err: "invalid_key", Description: "Rante's event signing keys could not be fetched.", Cause: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &EventError{Err: "invalid_key", Description: fmt.Sprintf("Rante's event signing keys answered %d.", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &EventError{Err: "invalid_key", Description: "Rante's event signing keys could not be read.", Cause: err}
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil || set.Keys == nil {
		return nil, &EventError{Err: "invalid_key", Description: "Rante's event signing keys are not a JSON Web Key Set.", Cause: err}
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, raw := range set.Keys {
		var jwk struct {
			Kty string  `json:"kty"`
			Crv string  `json:"crv"`
			X   string  `json:"x"`
			Y   string  `json:"y"`
			Kid string  `json:"kid"`
			Alg *string `json:"alg"`
			Use *string `json:"use"`
		}
		if json.Unmarshal(raw, &jwk) != nil || jwk.Kid == "" || jwk.Kty != "EC" || jwk.Crv != "P-256" {
			continue // a key type this SDK does not use
		}
		if (jwk.Use != nil && *jwk.Use != "sig") || (jwk.Alg != nil && *jwk.Alg != "ES256") {
			continue
		}
		key := p256PublicKey(jwk.X, jwk.Y)
		if key == nil {
			continue
		}
		if _, dup := keys[jwk.Kid]; !dup {
			keys[jwk.Kid] = key
		}
	}
	return keys, nil
}

// p256PublicKey returns the P-256 public key of base64url coordinates, or nil when they are not a point of the curve.
func p256PublicKey(x, y string) *ecdsa.PublicKey {
	xb, errX := base64.RawURLEncoding.DecodeString(x)
	yb, errY := base64.RawURLEncoding.DecodeString(y)
	if errX != nil || errY != nil || len(xb) != 32 || len(yb) != 32 {
		return nil
	}
	curve := elliptic.P256()
	px, py := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
	if !curve.IsOnCurve(px, py) {
		return nil
	}
	return &ecdsa.PublicKey{Curve: curve, X: px, Y: py}
}

// ------------------------------------------------------------------------------------------------ helpers

// isEventTyp reports whether a typ is secevent+jwt (a lifecycle event), in any case, with or without the
// application/ prefix.
func isEventTyp(typ string) bool {
	return strings.TrimPrefix(strings.ToLower(typ), "application/") == "secevent+jwt"
}

// headerTyp returns the typ of a compact JWT's header, or "" when it has none.
func headerTyp(token string) string {
	head, _, _ := strings.Cut(token, ".")
	data, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ""
	}
	var header map[string]any
	if json.Unmarshal(data, &header) != nil {
		return ""
	}
	typ, _ := header["typ"].(string)
	return typ
}

// eventJSONObject decodes a base64url JSON object without repeated members; numbers are json.Number.
func eventJSONObject(segment string) (map[string]any, bool) {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil || !utf8.Valid(data) || repeatsMembers(data) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false // something after the object
	}
	return object, true
}

// repeatsMembers reports whether data is not a JSON object or names a top-level member twice: JSON parsers disagree
// on which value wins.
func repeatsMembers(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return true
	}
	seen := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return true
		}
		name, _ := key.(string)
		if seen[name] {
			return true
		}
		seen[name] = true
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			return true
		}
	}
	return false
}

// wholeNumber reads a JSON number (not text) without a fraction.
func wholeNumber(value any) (int64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := n.Int64(); err == nil {
		return i, true
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) > maxEventSequence {
		return 0, false
	}
	return int64(f), true
}

func unixTime(seconds float64) time.Time {
	whole := math.Floor(seconds)
	return time.Unix(int64(whole), int64(math.Round((seconds-whole)*1e9))).UTC()
}

// ------------------------------------------------------------------------------------------------ HTTP helpers

// ChallengeResponse is the JSON body to answer an app.events.verify event with (status 200): {"challenge": its
// challenge}. It returns an error for any other event type, and an *EventError (invalid_request) when the challenge is
// missing.
func ChallengeResponse(event *Event) (map[string]string, error) {
	if event == nil || event.Type != VerifyEventType {
		return nil, errors.New("ranteapps: only an " + VerifyEventType + " event carries a challenge")
	}
	challenge, _ := event.Data["challenge"].(string)
	if challenge == "" {
		return nil, eventRequest("The verify event carries no challenge.")
	}
	return map[string]string{"challenge": challenge}, nil
}

// WriteEventError answers a refused event: 400 with the JSON body {"err","description"} for an *EventError, 500 for
// any other error.
func WriteEventError(w http.ResponseWriter, err error) {
	var e *EventError
	if !errors.As(err, &e) {
		http.Error(w, "The event could not be handled.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status())
	_ = json.NewEncoder(w).Encode(e.Body())
}
