package protocol

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGoldenVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	tsk := FormatPrivateKey(priv)
	tpk := FormatPublicKey(pub)
	kid := KeyID(pub)

	if len(tsk) != 43 {
		t.Fatalf("unexpected private key format: len=%d %q", len(tsk), tsk)
	}
	if len(tpk) != 43 {
		t.Fatalf("unexpected public key format: len=%d %q", len(tpk), tpk)
	}
	if len(kid) != 16 {
		t.Fatalf("unexpected kid length: %d (%q)", len(kid), kid)
	}

	ts := int64(1700000000)
	body := []byte("hello temo")
	header := SignRequest(priv, "POST", "/api/pages", ts, body)
	t.Logf("GOLDEN pub=%s", tpk)
	t.Logf("GOLDEN kid=%s", kid)
	t.Logf("GOLDEN header=%s", header)

	kr, err := NewKeyRing(map[string]string{"macbook": tpk})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	clientID, err := kr.VerifyRequest(header, "POST", "/api/pages", body, time.Unix(ts, 0))
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if clientID != "macbook" {
		t.Fatalf("clientID = %q, want macbook", clientID)
	}
}

func TestAuthValidationAndEdgeCases(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tpk := FormatPublicKey(pub)
	kr, err := NewKeyRing(map[string]string{"laptop": tpk})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1700000000, 0)
	body := []byte(`{"ok":true}`)
	header := SignRequest(priv, "POST", "/api/pages", now.Unix(), body)

	// RFC 9110 §11.1 case-insensitive scheme
	lowerHeader := strings.Replace(header, "TEMO-Ed25519", "temo-ed25519", 1)
	if id, err := kr.VerifyRequest(lowerHeader, "POST", "/api/pages", body, now); err != nil || id != "laptop" {
		t.Fatalf("lowercase scheme verify failed: id=%q err=%v", id, err)
	}

	// Missing header
	if _, err := kr.VerifyRequest("", "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthMissing) {
		t.Fatalf("expected ErrAuthMissing, got %v", err)
	}

	// Unsupported auth scheme rejected
	if _, err := kr.VerifyRequest("Bearer unsupported", "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for Bearer, got %v", err)
	}

	// Expired past (>300s) and future (>300s)
	if _, err := kr.VerifyRequest(header, "POST", "/api/pages", body, now.Add(301*time.Second)); !errors.Is(err, ErrAuthExpired) {
		t.Fatalf("expected ErrAuthExpired (past), got %v", err)
	}
	if _, err := kr.VerifyRequest(header, "POST", "/api/pages", body, now.Add(-301*time.Second)); !errors.Is(err, ErrAuthExpired) {
		t.Fatalf("expected ErrAuthExpired (future), got %v", err)
	}

	// Tampered body / path / method
	if _, err := kr.VerifyRequest(header, "POST", "/api/pages", []byte("tampered"), now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered body, got %v", err)
	}
	if _, err := kr.VerifyRequest(header, "POST", "/api/pages/other", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered path, got %v", err)
	}
	if _, err := kr.VerifyRequest(header, "PUT", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered method, got %v", err)
	}

	// Unknown key
	otherPriv, _, _ := GenerateKeyPair()
	otherHeader := SignRequest(otherPriv, "POST", "/api/pages", now.Unix(), body)
	if _, err := kr.VerifyRequest(otherHeader, "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for unknown key, got %v", err)
	}

	// Duplicate public key across two ClientIDs fails fast
	if _, err := NewKeyRing(map[string]string{"a": tpk, "b": tpk}); err == nil {
		t.Fatalf("expected error for duplicate public key")
	}

	// Invalid length, invalid chars, and padded base64 rejected
	for _, bad := range []string{"short", tpk + "=", "!!!invalid!!!", strings.Repeat("A", 42)} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("expected ParsePublicKey(%q) to fail", bad)
		}
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Errorf("expected ParsePrivateKey(%q) to fail", bad)
		}
	}
}

func TestOpenSSLPEMInterop(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	gotPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	if FormatPrivateKey(gotPriv) != FormatPrivateKey(priv) {
		t.Fatalf("PEM private key mismatch")
	}

	gotPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	if FormatPublicKey(gotPub) != FormatPublicKey(pub) {
		t.Fatalf("PEM public key mismatch")
	}

	// Runtime parsers must reject PEM directly and point users to `temo keygen --from-pem`.
	if _, err := ParsePrivateKey(privPEM); err == nil || !strings.Contains(err.Error(), "keygen --from-pem") {
		t.Fatalf("expected ParsePrivateKey to reject PEM with conversion hint, got: %v", err)
	}
	if _, err := ParsePublicKey(pubPEM); err == nil || !strings.Contains(err.Error(), "keygen --from-pem") {
		t.Fatalf("expected ParsePublicKey to reject PEM with conversion hint, got: %v", err)
	}
}

func TestParsePublicKeysString(t *testing.T) {
	_, pub1, _ := GenerateKeyPair()
	_, pub2, _ := GenerateKeyPair()
	k1 := FormatPublicKey(pub1)
	k2 := FormatPublicKey(pub2)

	// JSON object
	m, err := ParsePublicKeysString(`{"macbook":"` + k1 + `","ci":"` + k2 + `"}`)
	if err != nil || len(m) != 2 || m["macbook"] != k1 {
		t.Fatalf("JSON parse failed: %v %+v", err, m)
	}

	// label:pk + bare pk
	m2, err := ParsePublicKeysString("laptop:" + k1 + "," + k2)
	if err != nil || len(m2) != 2 || m2["laptop"] != k1 || m2[KeyID(pub2)] != k2 {
		t.Fatalf("list parse failed: %v %+v", err, m2)
	}
}

func TestExpandEnvPlaceholders(t *testing.T) {
	env := map[string]string{"TEMO_PORT": "9090"}
	getter := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
	got := ExpandEnvPlaceholders(`addr: "0.0.0.0:${env.TEMO_PORT:-5021}" data: "${env.TEMO_DATA:-/data}" empty: "${env.MISSING}" raw: "$HOME"`, getter)
	want := `addr: "0.0.0.0:9090" data: "/data" empty: "" raw: "$HOME"`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
