package ranteapps

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// localEvents is a stand-in for Rante's event key publishing, for the tests: a JWKS on 127.0.0.1 with keys generated
// for the run, plus a signer that builds the tokens of conformance/events.json.
type localEvents struct {
	server    *httptest.Server
	jwksURL   string
	ec1       *ecdsa.PrivateKey
	ec2       *ecdsa.PrivateKey
	other     *ecdsa.PrivateKey
	rsa1      *rsa.PrivateKey
	kid       string // the RFC 7638 thumbprint of ec-1
	kid2      string // the RFC 7638 thumbprint of ec-2
	published []map[string]string
	count     atomic.Int32
	mode      atomic.Value // "ok", "error" (the JWKS answers 500) or "not-json"
}

// thumbprint is the RFC 7638 thumbprint of an EC key: SHA-256 of its required members, sorted, without whitespace.
func thumbprint(key *ecdsa.PrivateKey) string {
	jwk := ecJWK(key, "")
	members := `{"crv":"P-256","kty":"EC","x":"` + jwk["x"] + `","y":"` + jwk["y"] + `"}`
	sum := sha256.Sum256([]byte(members))
	return b64(sum[:])
}

func startLocalEvents(t *testing.T) *localEvents {
	t.Helper()
	newEC := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	l := &localEvents{ec1: newEC(), ec2: newEC(), other: newEC(), rsa1: rsaKey}
	l.kid, l.kid2 = thumbprint(l.ec1), thumbprint(l.ec2)
	l.published = []map[string]string{ecJWK(l.ec1, l.kid), ecJWK(l.ec2, l.kid2), rsaJWK(l.rsa1, "rsa-1")}
	l.mode.Store("ok")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/app-events/keys", func(w http.ResponseWriter, r *http.Request) {
		l.count.Add(1)
		switch l.mode.Load() {
		case "error":
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		case "not-json":
			_, _ = w.Write([]byte("not json"))
			return
		}
		writeJSON(w, map[string]any{"keys": l.published})
	})
	l.server = httptest.NewServer(mux)
	l.jwksURL = l.server.URL + "/api/v1/app-events/keys"
	t.Cleanup(l.server.Close)
	return l
}

// token signs header + claims. how: es256 | es256-second | other-key | rs256 | hs256-public-key | none.
func (l *localEvents) token(t *testing.T, header, claims map[string]any, how string) string {
	t.Helper()
	head := map[string]any{}
	for k, v := range header {
		head[k] = v
	}
	switch how {
	case "es256-second":
		head["kid"] = l.kid2
	case "rs256":
		head["alg"], head["kid"] = "RS256", "rsa-1"
	case "hs256-public-key":
		head["alg"] = "HS256"
	case "none":
		head["alg"] = "none"
	}
	headJSON, _ := json.Marshal(head)
	claimsJSON, _ := json.Marshal(claims)
	input := b64(headJSON) + "." + b64(claimsJSON)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	var err error
	switch how {
	case "none":
		signature = nil
	case "rs256":
		signature, err = rsa.SignPKCS1v15(rand.Reader, l.rsa1, crypto.SHA256, digest[:])
	case "hs256-public-key":
		der, e := x509.MarshalPKIXPublicKey(&l.ec1.PublicKey)
		err = e
		mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	default:
		key := l.ec1
		if how == "es256-second" {
			key = l.ec2
		} else if how == "other-key" {
			key = l.other
		}
		r, s, e := ecdsa.Sign(rand.Reader, key, digest[:])
		err = e
		if e == nil {
			signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(signature)
}

// ------------------------------------------------------------------------------------------------ conformance cases

type eventsDocument struct {
	AppID    string           `json:"appId"`
	TenantID string           `json:"tenantId"`
	Issuer   string           `json:"issuer"`
	Header   map[string]any   `json:"header"`
	Claims   map[string]any   `json:"claims"`
	Cases    []map[string]any `json:"cases"`
}

func loadEvents(t *testing.T) *eventsDocument {
	t.Helper()
	data, err := os.ReadFile("testdata/events.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc eventsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// resolve replaces the placeholders of conformance/events.json (see its description).
func (l *localEvents) resolve(doc *eventsDocument, value any, now int64) any {
	switch v := value.(type) {
	case string:
		if m := nowPattern.FindStringSubmatch(v); m != nil {
			offset := int64(0)
			if m[1] != "" {
				offset, _ = strconv.ParseInt(m[1], 10, 64)
			}
			return now + offset
		}
		s := strings.ReplaceAll(v, "$APPID", strings.ToUpper(doc.AppID))
		s = strings.ReplaceAll(s, "$appId", doc.AppID)
		s = strings.ReplaceAll(s, "$tenantId", doc.TenantID)
		s = strings.ReplaceAll(s, "$issuer", doc.Issuer)
		s = strings.ReplaceAll(s, "$kid2", l.kid2)
		s = strings.ReplaceAll(s, "$kid", l.kid)
		return s
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = l.resolve(doc, item, now)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			out[k] = l.resolve(doc, item, now)
		}
		return out
	}
	return value
}

// merge resolves base and applies changes: an object member replaces the base member (events whole, never merged)
// and null removes it.
func (l *localEvents) merge(doc *eventsDocument, base map[string]any, changes any, now int64) map[string]any {
	out := l.resolve(doc, base, now).(map[string]any)
	if extra, ok := changes.(map[string]any); ok {
		for k, v := range l.resolve(doc, extra, now).(map[string]any) {
			if v == nil {
				delete(out, k)
			} else {
				out[k] = v
			}
		}
	}
	return out
}

// buildToken builds the token of one conformance case.
func (l *localEvents) buildToken(t *testing.T, doc *eventsDocument, testCase map[string]any, now int64) string {
	t.Helper()
	if raw, ok := testCase["raw"].(string); ok {
		return raw
	}
	header := l.merge(doc, doc.Header, testCase["header"], now)
	claims := l.merge(doc, doc.Claims, testCase["claims"], now)
	if pad, ok := testCase["pad"].(float64); ok {
		claims["pad"] = strings.Repeat("a", int(pad))
	}
	how, _ := testCase["sign"].(string)
	if how == "" {
		how = "es256"
	}
	token := l.token(t, header, claims, how)
	if tamper, _ := testCase["tamper"].(bool); tamper {
		parts := strings.Split(token, ".")
		changed := map[string]any{}
		for k, v := range claims {
			changed[k] = v
		}
		changed["seq"] = 1
		data, _ := json.Marshal(changed)
		parts[1] = b64(data)
		token = strings.Join(parts, ".")
	}
	return token
}
