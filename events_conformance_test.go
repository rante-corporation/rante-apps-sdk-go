package ranteapps

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// TestEventConformance runs testdata/events.json (a copy of rante-apps-sdk/conformance/events.json): the lifecycle
// event cases every Rante Apps server SDK passes, in every language.
func TestEventConformance(t *testing.T) {
	keys := startLocalEvents(t)
	doc := loadEvents(t)
	shared, err := NewEventVerifier(EventConfig{AppID: doc.AppID, JWKSURL: keys.jwksURL, Issuer: doc.Issuer})
	if err != nil {
		t.Fatal(err)
	}
	// The cases' numbers are float64 (encoding/json) and their times int64 (resolve).
	fields := map[string]func(*Event) any{
		"id":         func(e *Event) any { return e.ID },
		"type":       func(e *Event) any { return e.Type },
		"tenantId":   func(e *Event) any { return e.TenantID },
		"sequence":   func(e *Event) any { return float64(e.Sequence) },
		"occurredAt": func(e *Event) any { return e.OccurredAt.Unix() },
		"data":       func(e *Event) any { return e.Data },
	}
	for _, testCase := range doc.Cases {
		name, _ := testCase["name"].(string)
		t.Run(name, func(t *testing.T) {
			now := time.Now().Unix()
			verifier := shared
			if raw, ok := testCase["options"].(map[string]any); ok {
				options := keys.resolve(doc, raw, now).(map[string]any)
				cfg := EventConfig{AppID: doc.AppID, JWKSURL: keys.jwksURL, Issuer: doc.Issuer}
				if appID, ok := options["appId"].(string); ok {
					cfg.AppID = appID
				}
				if issuer, ok := options["issuer"].(string); ok {
					cfg.Issuer = issuer
				}
				if seconds, ok := options["maxAgeSeconds"].(float64); ok {
					cfg.MaxAge = time.Duration(seconds * float64(time.Second))
				}
				if seconds, ok := options["clockSkewSeconds"].(float64); ok {
					cfg.ClockSkew = time.Duration(seconds * float64(time.Second))
					if seconds == 0 {
						cfg.ClockSkew = -1 // none
					}
				}
				v, err := NewEventVerifier(cfg)
				if err != nil {
					t.Fatal(err)
				}
				verifier = v
			}
			token := keys.buildToken(t, doc, testCase, now)
			event, err := verifier.Verify(context.Background(), token)
			expect, _ := testCase["expect"].(string)
			if expect == "" {
				if err != nil {
					t.Fatalf("expected a valid event, got %v", err)
				}
				if expected, ok := testCase["event"].(map[string]any); ok {
					for field, value := range keys.resolve(doc, expected, now).(map[string]any) {
						if field == "issuedAt" {
							continue // not compared
						}
						get, known := fields[field]
						if !known {
							t.Fatalf("unknown event field %s", field)
						}
						if got := get(event); !reflect.DeepEqual(got, value) {
							t.Errorf("%s: got %v, want %v", field, got, value)
						}
					}
				}
				if expected, ok := testCase["challengeResponse"].(map[string]any); ok {
					answer, err := ChallengeResponse(event)
					if err != nil {
						t.Fatal(err)
					}
					got := map[string]any{}
					for k, v := range answer {
						got[k] = v
					}
					if want := keys.resolve(doc, expected, now); !reflect.DeepEqual(got, want) {
						t.Errorf("challenge response: got %v, want %v", got, want)
					}
				}
				return
			}
			var e *EventError
			if !errors.As(err, &e) {
				t.Fatalf("expected %s, got %v", expect, err)
			}
			if e.Err != expect {
				t.Fatalf("expected %s, got %s: %s", expect, e.Err, e.Description)
			}
		})
	}
}
