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

func verifyRequest(kr *KeyRing, header, method, path string, body []byte, now time.Time) (*VerifiedHeader, error) {
	vh, err := kr.CheckHeader(header, now)
	if err != nil {
		return nil, err
	}
	if err := vh.VerifyBody(method, path, body); err != nil {
		return nil, err
	}
	return vh, nil
}

func TestGoldenVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	privKey := FormatPrivateKey(priv)
	pubKey := FormatPublicKey(pub)
	kid := KeyID(pub)

	if len(privKey) != 43 {
		t.Fatalf("unexpected private key format: len=%d %q", len(privKey), privKey)
	}
	if len(pubKey) != 43 {
		t.Fatalf("unexpected public key format: len=%d %q", len(pubKey), pubKey)
	}
	if len(kid) != 16 {
		t.Fatalf("unexpected kid length: %d (%q)", len(kid), kid)
	}

	ts := int64(1700000000)
	body := []byte("hello temo")
	header := SignRequest(priv, "POST", "/api/pages", ts, body)
	t.Logf("GOLDEN pub=%s", pubKey)
	t.Logf("GOLDEN kid=%s", kid)
	t.Logf("GOLDEN header=%s", header)

	kr, err := NewKeyRing(map[string]string{"macbook": pubKey})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	vh, err := verifyRequest(kr, header, "POST", "/api/pages", body, time.Unix(ts, 0))
	if err != nil {
		t.Fatalf("verifyRequest: %v", err)
	}
	if vh.ClientID != "macbook" {
		t.Fatalf("clientID = %q, want macbook", vh.ClientID)
	}
}

func TestAuthValidationAndEdgeCases(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubKey := FormatPublicKey(pub)
	kr, err := NewKeyRing(map[string]string{"laptop": pubKey})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1700000000, 0)
	body := []byte(`{"ok":true}`)
	header := SignRequest(priv, "POST", "/api/pages", now.Unix(), body)

	// RFC 9110 §11.1 case-insensitive scheme
	lowerHeader := strings.Replace(header, "TEMO-Ed25519", "temo-ed25519", 1)
	if vh, err := verifyRequest(kr, lowerHeader, "POST", "/api/pages", body, now); err != nil || vh.ClientID != "laptop" {
		t.Fatalf("lowercase scheme verify failed: vh=%+v err=%v", vh, err)
	}

	// Missing header
	if _, err := verifyRequest(kr, "", "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthMissing) {
		t.Fatalf("expected ErrAuthMissing, got %v", err)
	}

	// Unsupported auth scheme rejected
	if _, err := verifyRequest(kr, "Bearer unsupported", "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for Bearer, got %v", err)
	}

	// Expired past (>300s) and future (>300s)
	if _, err := verifyRequest(kr, header, "POST", "/api/pages", body, now.Add(301*time.Second)); !errors.Is(err, ErrAuthExpired) {
		t.Fatalf("expected ErrAuthExpired (past), got %v", err)
	}
	if _, err := verifyRequest(kr, header, "POST", "/api/pages", body, now.Add(-301*time.Second)); !errors.Is(err, ErrAuthExpired) {
		t.Fatalf("expected ErrAuthExpired (future), got %v", err)
	}

	// Tampered body / path / method
	if _, err := verifyRequest(kr, header, "POST", "/api/pages", []byte("tampered"), now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered body, got %v", err)
	}
	if _, err := verifyRequest(kr, header, "POST", "/api/pages/other", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered path, got %v", err)
	}
	if _, err := verifyRequest(kr, header, "PUT", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for tampered method, got %v", err)
	}

	// Unknown key
	otherPriv, _, _ := GenerateKeyPair()
	otherHeader := SignRequest(otherPriv, "POST", "/api/pages", now.Unix(), body)
	if _, err := verifyRequest(kr, otherHeader, "POST", "/api/pages", body, now); !errors.Is(err, ErrAuthInvalid) {
		t.Fatalf("expected ErrAuthInvalid for unknown key, got %v", err)
	}

	// Duplicate public key across two ClientIDs fails fast
	if _, err := NewKeyRing(map[string]string{"a": pubKey, "b": pubKey}); err == nil {
		t.Fatalf("expected error for duplicate public key")
	}

	// Invalid length, invalid chars, and padded base64 rejected
	for _, bad := range []string{"short", pubKey + "=", "!!!invalid!!!", strings.Repeat("A", 42)} {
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

func TestOwnerFromClientIDAndAdmins(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "bob", want: "bob"},
		{in: "Alice/MacBook", want: "alice"},
		{in: " ops/ci-1 ", want: "ops"},
		{in: "alice / macbook", wantErr: true},
		{in: "al ice", wantErr: true},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: "/macbook", wantErr: true},
		{in: "alice/", wantErr: true},
		{in: "a/b/c", wantErr: true},
	}
	for _, tc := range cases {
		got, err := OwnerFromClientID(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("OwnerFromClientID(%q) succeeded (%q), want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("OwnerFromClientID(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("OwnerFromClientID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	gotAdmins := NormalizeAdmins(" Alice/MacBook, ops, , alice/macbook , BOB ")
	wantAdmins := []string{"alice/macbook", "ops", "bob"}
	if len(gotAdmins) != len(wantAdmins) {
		t.Fatalf("NormalizeAdmins = %v, want %v", gotAdmins, wantAdmins)
	}
	for i := range wantAdmins {
		if gotAdmins[i] != wantAdmins[i] {
			t.Fatalf("NormalizeAdmins[%d] = %q, want %q", i, gotAdmins[i], wantAdmins[i])
		}
	}

	norm := NormalizeAdmins("Alice, ops", "OPS", "bob")
	if len(norm) != 3 || norm[0] != "alice" || norm[1] != "ops" || norm[2] != "bob" {
		t.Fatalf("NormalizeAdmins = %v", norm)
	}

	// Per-device admin vs whole-user admin vs invalid ClientID.
	aliceMBPriv, aliceMBPub, _ := GenerateKeyPair()
	aliceCIPriv, aliceCIPub, _ := GenerateKeyPair()
	bobPriv, bobPub, _ := GenerateKeyPair()
	pks := map[string]string{
		"alice/macbook": FormatPublicKey(aliceMBPub),
		"alice/ci":      FormatPublicKey(aliceCIPub),
		"bob":           FormatPublicKey(bobPub),
	}
	now := time.Unix(1700000000, 0)

	krDevice, err := NewKeyRing(pks, "Alice/MacBook")
	if err != nil {
		t.Fatalf("NewKeyRing(per-device): %v", err)
	}
	vhMB, err := krDevice.CheckHeader(SignRequest(aliceMBPriv, "GET", "/api/pages", now.Unix(), nil), now)
	if err != nil || vhMB.Owner != "alice" || !vhMB.IsAdmin {
		t.Fatalf("alice/macbook expected owner=alice admin=true, got %+v err=%v", vhMB, err)
	}
	vhCI, err := krDevice.CheckHeader(SignRequest(aliceCIPriv, "GET", "/api/pages", now.Unix(), nil), now)
	if err != nil || vhCI.Owner != "alice" || vhCI.IsAdmin {
		t.Fatalf("alice/ci expected owner=alice admin=false, got %+v err=%v", vhCI, err)
	}

	krUser, err := NewKeyRing(pks, "Alice")
	if err != nil {
		t.Fatalf("NewKeyRing(whole-user): %v", err)
	}
	vhMB2, err := krUser.CheckHeader(SignRequest(aliceMBPriv, "GET", "/api/pages", now.Unix(), nil), now)
	if err != nil || !vhMB2.IsAdmin {
		t.Fatalf("alice/macbook expected admin=true under whole-user grant, got %+v err=%v", vhMB2, err)
	}
	vhCI2, err := krUser.CheckHeader(SignRequest(aliceCIPriv, "GET", "/api/pages", now.Unix(), nil), now)
	if err != nil || !vhCI2.IsAdmin {
		t.Fatalf("alice/ci expected admin=true under whole-user grant, got %+v err=%v", vhCI2, err)
	}
	vhBob, err := krUser.CheckHeader(SignRequest(bobPriv, "GET", "/api/pages", now.Unix(), nil), now)
	if err != nil || vhBob.Owner != "bob" || vhBob.IsAdmin {
		t.Fatalf("bob expected owner=bob admin=false, got %+v err=%v", vhBob, err)
	}

	if _, err := NewKeyRing(map[string]string{"alice/": FormatPublicKey(aliceMBPub)}); err == nil {
		t.Fatalf("expected NewKeyRing to reject malformed clientID \"alice/\"")
	}
	if _, err := NewKeyRing(map[string]string{
		"Alice/mbp": FormatPublicKey(aliceMBPub),
		"alice/mbp": FormatPublicKey(aliceCIPub),
	}); err == nil {
		t.Fatalf("expected NewKeyRing to reject case-insensitive duplicate clientIDs")
	}
}
