package main

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// makeJWT はテスト用に署名なしの JWT 風文字列を作る
func makeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(payload)) + ".sig"
}

func TestRandomToken(t *testing.T) {
	a, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := randomToken()
	// 16 バイトを base64url（パディングなし）にすると 22 文字
	if len(a) != 22 || strings.ContainsAny(a, "=+/") {
		t.Errorf("unexpected token: %q", a)
	}
	if a == b {
		t.Errorf("tokens should differ: %q", a)
	}
}

func TestBuildAuthURL(t *testing.T) {
	u, err := url.Parse(buildAuthURL("cid", "http://127.0.0.1:8765", "st", "no", "a@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"client_id":     "cid",
		"response_type": "id_token",
		"response_mode": "form_post",
		"scope":         "openid email",
		"redirect_uri":  "http://127.0.0.1:8765",
		"state":         "st",
		"nonce":         "no",
		"login_hint":    "a@example.com",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}

	u, _ = url.Parse(buildAuthURL("cid", "http://127.0.0.1:8765", "st", "no", ""))
	if u.Query().Has("login_hint") {
		t.Error("login_hint should be omitted")
	}
}

func TestJWTNonce(t *testing.T) {
	got, err := jwtNonce(makeJWT(`{"nonce":"abc","email":"a@example.com"}`))
	if err != nil || got != "abc" {
		t.Errorf("got %q, %v", got, err)
	}

	// パディング付きでも読める
	padded := "x." + base64.URLEncoding.EncodeToString([]byte(`{"nonce":"n1"}`)) + ".y"
	got, err = jwtNonce(padded)
	if err != nil || got != "n1" {
		t.Errorf("padded: got %q, %v", got, err)
	}

	for _, bad := range []string{"", "nodots", "a.!!!.c", "a." + base64.RawURLEncoding.EncodeToString([]byte("notjson")) + ".c"} {
		if _, err := jwtNonce(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestVerify(t *testing.T) {
	tok := makeJWT(`{"nonce":"N"}`)

	got, err := verify(map[string]string{"id_token": tok, "state": "S"}, "S", "N")
	if err != nil || got != tok {
		t.Errorf("ok case: got %q, %v", got, err)
	}

	cases := []struct {
		name   string
		params map[string]string
		want   string
	}{
		{"timeout", nil, "authorization failed: timeout"},
		{"error", map[string]string{"error": "access_denied"}, `authorization failed: {error="access_denied"}`},
		{"state", map[string]string{"id_token": tok, "state": "X"}, "state mismatch"},
		{"nonce", map[string]string{"id_token": makeJWT(`{"nonce":"X"}`), "state": "S"}, "nonce mismatch"},
	}
	for _, c := range cases {
		_, err := verify(c.params, "S", "N")
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}
