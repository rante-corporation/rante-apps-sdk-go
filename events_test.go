package ranteapps

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testClock is a clock the tests move by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newEventVerifier(t *testing.T, keys *localEvents, change func(*EventConfig)) *EventVerifier {
	t.Helper()
	cfg := EventConfig{AppID: loadEvents(t).AppID, JWKSURL: keys.jwksURL}
	if change != nil {
		change(&cfg)
	}
	v, err := NewEventVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func eventToken(t *testing.T, keys *localEvents, now int64, testCase map[string]any) string {
	t.Helper()
	return keys.buildToken(t, loadEvents(t), testCase, now)
}

func eventErr(err error) string {
	var e *EventError
	if errors.As(err, &e) {
		return e.Err
	}
	return ""
}

func TestTheEventOptionsAreChecked(t *testing.T) {
	app := "3f2b8c1e-7d4a-4e9b-a6c5-1d2e3f4a5b6c"
	bad := []EventConfig{
		{AppID: "contoso-app"},
		{AppID: app, JWKSURL: "http://keys.example.com/keys"},
		{AppID: app, JWKSURL: "/keys"},
		{AppID: app, MaxAge: time.Millisecond},
		{AppID: app, ClockSkew: time.Hour},
	}
	for i, cfg := range bad {
		if _, err := NewEventVerifier(cfg); code(err) != "invalid_configuration" {
			t.Errorf("case %d: got %v", i, err)
		}
	}
	v, err := NewEventVerifier(EventConfig{AppID: strings.ToUpper(app)})
	if err != nil || v.AppID() != app || v.JWKSURL() != "https://api.rante.com/api/v1/app-events/keys" || v.Issuer() != "https://api.rante.com/app-events" {
		t.Fatalf("defaults: %v %v", v, err)
	}
}

func TestEventKeysAreCachedAndAnUnknownKidRefetchesAtMostEvery30Seconds(t *testing.T) {
	keys := startLocalEvents(t)
	clock := &testClock{now: time.Unix(time.Now().Unix(), 0)}
	v := newEventVerifier(t, keys, func(c *EventConfig) { c.Now = clock.Now })
	valid := func() {
		t.Helper()
		if _, err := v.Verify(context.Background(), eventToken(t, keys, clock.Now().Unix(), map[string]any{})); err != nil {
			t.Fatal(err)
		}
	}
	unknownKid := func() {
		t.Helper()
		token := eventToken(t, keys, clock.Now().Unix(), map[string]any{"header": map[string]any{"kid": "key-unknown"}})
		if _, err := v.Verify(context.Background(), token); eventErr(err) != "invalid_key" {
			t.Fatalf("expected invalid_key, got %v", err)
		}
	}
	fetches := func(want int32, why string) {
		t.Helper()
		if got := keys.count.Load(); got != want {
			t.Fatalf("%s: keys fetched %d times, want %d", why, got, want)
		}
	}
	for i := 0; i < 3; i++ {
		valid()
	}
	fetches(1, "cached")
	unknownKid()
	clock.advance(29 * time.Second)
	unknownKid()
	fetches(1, "less than 30 seconds after the last fetch")
	clock.advance(time.Second)
	unknownKid()
	fetches(2, "30 seconds after the last fetch")
	unknownKid()
	fetches(2, "right after a fetch")
	clock.advance(599 * time.Second)
	valid()
	fetches(2, "the keys are 599 seconds old")
	clock.advance(time.Second)
	valid()
	fetches(3, "10 minutes old: fetched again")
}

func TestAnEventKeySourceFailureIsInvalidKeyAndTheNextCallFetchesAgain(t *testing.T) {
	keys := startLocalEvents(t)
	v := newEventVerifier(t, keys, nil)
	token := eventToken(t, keys, time.Now().Unix(), map[string]any{})
	keys.mode.Store("error")
	_, err := v.Verify(context.Background(), token)
	var e *EventError
	if !errors.As(err, &e) || e.Err != "invalid_key" || e.Status() != 400 {
		t.Fatalf("expected invalid_key, got %v", err)
	}
	if body := e.Body(); body["err"] != "invalid_key" || body["description"] != e.Description {
		t.Fatalf("%v", body)
	}
	keys.mode.Store("not-json")
	if _, err := v.Verify(context.Background(), token); eventErr(err) != "invalid_key" {
		t.Fatalf("expected invalid_key, got %v", err)
	}
	keys.mode.Store("ok")
	event, err := v.Verify(context.Background(), token)
	if err != nil || event.Type != "app.uninstalled" {
		t.Fatalf("%v %v", event, err)
	}
	if keys.count.Load() != 3 {
		t.Fatalf("keys fetched %d times", keys.count.Load())
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	address := closed.URL
	closed.Close()
	down := newEventVerifier(t, keys, func(c *EventConfig) { c.JWKSURL = address + "/keys" })
	if _, err := down.Verify(context.Background(), token); eventErr(err) != "invalid_key" {
		t.Fatalf("expected invalid_key, got %v", err)
	}
}

func TestTheEventFields(t *testing.T) {
	keys := startLocalEvents(t)
	doc := loadEvents(t)
	now := time.Now().Unix()
	token := eventToken(t, keys, now, map[string]any{"claims": map[string]any{"tid": strings.ToUpper(doc.TenantID)}})
	event, err := newEventVerifier(t, keys, nil).Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if event.ID != "6f1c2b8e-3d4a-4c5b-9e6f-7a8b9c0d1e2f" || event.TenantID != doc.TenantID || event.Sequence != 48213 {
		t.Fatalf("%+v", event)
	}
	if !event.IssuedAt.Equal(time.Unix(now, 0)) || !event.OccurredAt.Equal(time.Unix(now-5, 0)) || event.IssuedAt.Location() != time.UTC {
		t.Fatalf("%v %v", event.IssuedAt, event.OccurredAt)
	}
	if appData, _ := event.Data["appData"].(map[string]any); appData["purgeAfter"] != "2027-01-29T13:34:15Z" {
		t.Fatalf("%v", event.Data)
	}
}

func TestChallengeResponseAnswersOnlyTheVerifyEvent(t *testing.T) {
	keys := startLocalEvents(t)
	v := newEventVerifier(t, keys, nil)
	event, err := v.Verify(context.Background(), eventToken(t, keys, time.Now().Unix(), map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChallengeResponse(event); err == nil {
		t.Fatal("expected an error for app.uninstalled")
	}
	empty := map[string]any{"claims": map[string]any{"seq": 0, "events": map[string]any{"urn:rante:app-events:app.events.verify": map[string]any{}}}}
	verify, err := v.Verify(context.Background(), eventToken(t, keys, time.Now().Unix(), empty))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChallengeResponse(verify); eventErr(err) != "invalid_request" {
		t.Fatalf("expected invalid_request, got %v", err)
	}
}

func TestWriteEventError(t *testing.T) {
	recorder := httptest.NewRecorder()
	WriteEventError(recorder, &EventError{Err: "invalid_key", Description: "No key."})
	var body map[string]string
	_ = json.Unmarshal(recorder.Body.Bytes(), &body)
	if recorder.Code != 400 || body["err"] != "invalid_key" || body["description"] != "No key." {
		t.Fatalf("%d %v", recorder.Code, body)
	}
	other := httptest.NewRecorder()
	WriteEventError(other, errors.New("boom"))
	if other.Code != 500 {
		t.Fatalf("%d", other.Code)
	}
}

func TestTheTokenVerifierRefusesLifecycleEvents(t *testing.T) {
	login := startLocalLogin(t)
	v := newVerifier(t, login, nil)
	for _, typ := range []string{"secevent+jwt", "application/secevent+jwt", "SecEvent+JWT", "APPLICATION/SECEVENT+JWT"} {
		token := login.buildToken(t, loadCases(t), map[string]any{"header": map[string]any{"typ": typ}}, time.Now().Unix())
		if _, err := v.Verify(context.Background(), token); code(err) != "invalid_token" {
			t.Errorf("%s: expected invalid_token, got %v", typ, err)
		}
	}
	for _, typ := range []string{"JWT", "at+jwt", "secevent"} {
		token := login.buildToken(t, loadCases(t), map[string]any{"header": map[string]any{"typ": typ}}, time.Now().Unix())
		if _, err := v.Verify(context.Background(), token); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}
