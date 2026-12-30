package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// AuthScheme is the HTTP Authorization scheme (RFC 9110 §11.1 matched case-insensitively on the server).
	AuthScheme = "TEMO-Ed25519"
	// AuthDomain prefixes canonical request strings to prevent cross-protocol replay.
	AuthDomain = "temo-v1"

	// MaxClockSkew is the allowed timestamp drift between client and server.
	MaxClockSkew = 300 * time.Second

	// EmptyBodySHA256 is the lowercase hex SHA-256 digest of an empty byte slice.
	EmptyBodySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	// ErrAuthMissing is returned when the Authorization header is empty.
	ErrAuthMissing = errors.New("missing authorization header")
	// ErrAuthInvalid is returned when the header, key, or signature is invalid.
	ErrAuthInvalid = errors.New("invalid authorization signature")
	// ErrAuthExpired is returned when the request timestamp is outside MaxClockSkew.
	ErrAuthExpired = errors.New("signature expired: check system clock")

	envPlaceholderRe = regexp.MustCompile(`\$\{env\.([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)
)

// ExpandEnvPlaceholders replaces ${env.NAME} and ${env.NAME:-default} using getter.
// Bare '$' characters and other ${...} expressions are left untouched.
func ExpandEnvPlaceholders(input string, getter func(string) (string, bool)) string {
	return envPlaceholderRe.ReplaceAllStringFunc(input, func(match string) string {
		m := envPlaceholderRe.FindStringSubmatch(match)
		if m == nil {
			return match
		}
		name := m[1]
		hasDefault := strings.Contains(match, ":-")
		defaultVal := m[2]
		if v, ok := getter(name); ok && v != "" {
			return v
		}
		if hasDefault {
			return defaultVal
		}
		return ""
	})
}

// GenerateKeyPair creates a fresh Ed25519 key pair.
func GenerateKeyPair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// FormatPrivateKey encodes an Ed25519 private key seed as 43-char unpadded base64url.
func FormatPrivateKey(priv ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(priv.Seed())
}

// FormatPublicKey encodes an Ed25519 public key as 43-char unpadded base64url.
func FormatPublicKey(pub ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(pub)
}

// KeyID returns the 16-char base64url key identifier: base64url(SHA-256(pub)[:12]).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// ParsePrivateKey accepts a 43-char unpadded base64url-encoded 32-byte Ed25519 private seed.
// Use ParsePrivateKeyPEM (via `temo keygen --from-pem`) to convert OpenSSL Ed25519 PEM keys.
func ParsePrivateKey(input string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("empty private key")
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		return nil, errors.New("PEM format is not accepted directly; run `temo keygen --from-pem <file>` to convert")
	}
	seed, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid private key length %d, want %d", len(seed), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParsePrivateKeyPEM parses an OpenSSL PKCS#8 Ed25519 private key PEM (for `temo keygen --from-pem`).
func ParsePrivateKeyPEM(input string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(input)))
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	edPriv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 private key, got %T", parsed)
	}
	return edPriv, nil
}

// ParsePublicKey accepts a 43-char unpadded base64url-encoded 32-byte Ed25519 public key.
// Use ParsePublicKeyPEM (via `temo keygen --from-pem`) to convert OpenSSL Ed25519 PEM keys.
func ParsePublicKey(input string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("empty public key")
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		return nil, errors.New("PEM format is not accepted directly; run `temo keygen --from-pem <file>` to convert")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePublicKeyPEM parses an OpenSSL SPKI Ed25519 public key PEM (for `temo keygen --from-pem`).
func ParsePublicKeyPEM(input string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(input)))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SPKI public key: %w", err)
	}
	edPub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 public key, got %T", parsed)
	}
	return edPub, nil
}

// ParsePublicKeysString parses TEMO_PUBLIC_KEYS from either a JSON object
// ({"macbook":"<pubkey>"}) or a comma-separated list ("macbook:<pubkey>,<pubkey>").
// Bare public keys are labeled with their derived KeyID.
func ParsePublicKeysString(spec string) (map[string]string, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil, errors.New("empty public keys configuration")
	}
	if strings.HasPrefix(s, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			return nil, fmt.Errorf("parse public keys JSON: %w", err)
		}
		if len(m) == 0 {
			return nil, errors.New("public keys JSON map is empty")
		}
		return m, nil
	}

	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		var label, rawKey string
		if idx := strings.IndexByte(item, ':'); idx > 0 {
			label = strings.TrimSpace(item[:idx])
			rawKey = strings.TrimSpace(item[idx+1:])
		} else {
			rawKey = item
		}
		pub, err := ParsePublicKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("invalid public key entry %q: %w", item, err)
		}
		if label == "" {
			label = KeyID(pub)
		}
		if _, exists := out[label]; exists {
			return nil, fmt.Errorf("duplicate client ID %q in public keys", label)
		}
		out[label] = rawKey
	}
	if len(out) == 0 {
		return nil, errors.New("no valid public keys found")
	}
	return out, nil
}

// BodySHA256Hex returns the lowercase hex SHA-256 digest of body.
func BodySHA256Hex(body []byte) string {
	if len(body) == 0 {
		return EmptyBodySHA256
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// CanonicalRequest builds the exact UTF-8 byte sequence signed by TEMO-Ed25519.
func CanonicalRequest(method, path string, ts int64, bodySHA256Hex string) []byte {
	s := AuthDomain + "\n" +
		strings.ToUpper(method) + "\n" +
		path + "\n" +
		strconv.FormatInt(ts, 10) + "\n" +
		strings.ToLower(bodySHA256Hex)
	return []byte(s)
}

// SignRequest produces the Authorization header value for an HTTP request.
func SignRequest(priv ed25519.PrivateKey, method, path string, ts int64, body []byte) string {
	pub := priv.Public().(ed25519.PublicKey)
	kid := KeyID(pub)
	msg := CanonicalRequest(method, path, ts, BodySHA256Hex(body))
	sig := ed25519.Sign(priv, msg)
	return fmt.Sprintf("%s kid=%s, ts=%d, sig=%s",
		AuthScheme,
		kid,
		ts,
		base64.RawURLEncoding.EncodeToString(sig),
	)
}

// ParseAuthHeader parses "TEMO-Ed25519 kid=<kid>, ts=<unix_sec>, sig=<base64url>".
// Per RFC 9110 §11.1, the authentication scheme is matched case-insensitively.
func ParseAuthHeader(header string) (kid string, ts int64, sig []byte, err error) {
	h := strings.TrimSpace(header)
	if h == "" {
		return "", 0, nil, ErrAuthMissing
	}
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, AuthScheme) {
		return "", 0, nil, ErrAuthInvalid
	}

	var hasKid, hasTS, hasSig bool
	for _, part := range strings.Split(rest, ",") {
		kv := strings.TrimSpace(part)
		if kv == "" {
			continue
		}
		k, v, found := strings.Cut(kv, "=")
		if !found {
			return "", 0, nil, ErrAuthInvalid
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "kid":
			if hasKid || v == "" {
				return "", 0, nil, ErrAuthInvalid
			}
			kid = v
			hasKid = true
		case "ts":
			if hasTS || v == "" {
				return "", 0, nil, ErrAuthInvalid
			}
			parsed, parseErr := strconv.ParseInt(v, 10, 64)
			if parseErr != nil {
				return "", 0, nil, ErrAuthInvalid
			}
			ts = parsed
			hasTS = true
		case "sig":
			if hasSig || v == "" {
				return "", 0, nil, ErrAuthInvalid
			}
			decoded, decErr := base64.RawURLEncoding.DecodeString(v)
			if decErr != nil || len(decoded) != ed25519.SignatureSize {
				return "", 0, nil, ErrAuthInvalid
			}
			sig = decoded
			hasSig = true
		default:
			return "", 0, nil, ErrAuthInvalid
		}
	}

	if !hasKid || !hasTS || !hasSig {
		return "", 0, nil, ErrAuthInvalid
	}
	return kid, ts, sig, nil
}

// OwnerFromClientID extracts the normalized lowercase owner from a ClientID.
// Accepted formats are "user" or "user/device" with no whitespace. Empty strings,
// leading/trailing slashes, and multiple slashes are rejected.
func OwnerFromClientID(clientID string) (string, error) {
	s := strings.TrimSpace(clientID)
	if s == "" {
		return "", errors.New("empty client ID")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid client ID %q: must not contain whitespace", clientID)
	}
	user, device, hasSlash := strings.Cut(s, "/")
	if !hasSlash {
		return strings.ToLower(s), nil
	}
	if user == "" || device == "" || strings.Contains(device, "/") {
		return "", fmt.Errorf("invalid client ID %q: expected \"user\" or \"user/device\"", clientID)
	}
	return strings.ToLower(user), nil
}

// NormalizeAdmins splits comma-separated entries, trims whitespace, lowercases,
// skips empties, and deduplicates while preserving order.
func NormalizeAdmins(entries ...string) []string {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		for _, part := range strings.Split(entry, ",") {
			item := strings.ToLower(strings.TrimSpace(part))
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type keyEntry struct {
	clientID string
	owner    string
	isAdmin  bool
	pub      ed25519.PublicKey
}

// KeyRing indexes authorized Ed25519 public keys by their derived KeyID.
type KeyRing struct {
	byKID map[string]keyEntry
}

// NewKeyRing validates and indexes a ClientID -> PublicKey map with optional admin
// owners or ClientIDs. It fails if the map is empty, any client ID or key is
// invalid, or two client IDs share the same public key.
func NewKeyRing(pks map[string]string, admins ...string) (*KeyRing, error) {
	if len(pks) == 0 {
		return nil, errors.New("missing public keys: configure pks in server.yaml or pass --public-keys / set TEMO_PUBLIC_KEYS")
	}
	normalizedAdmins := NormalizeAdmins(admins...)
	adminSet := make(map[string]bool, len(normalizedAdmins))
	for _, a := range normalizedAdmins {
		adminSet[a] = true
	}

	byKID := make(map[string]keyEntry, len(pks))
	seenIDs := make(map[string]string, len(pks))
	for clientID, rawKey := range pks {
		id := strings.TrimSpace(clientID)
		owner, err := OwnerFromClientID(id)
		if err != nil {
			return nil, fmt.Errorf("invalid public keys config: %w", err)
		}
		lowerID := strings.ToLower(id)
		if prevID, exists := seenIDs[lowerID]; exists {
			return nil, fmt.Errorf("duplicate client ID %q (conflicts with %q)", id, prevID)
		}
		pub, err := ParsePublicKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("invalid public key for client %q: %w", id, err)
		}
		kid := KeyID(pub)
		if prev, exists := byKID[kid]; exists {
			return nil, fmt.Errorf("duplicate public key (kid=%s) shared by clients %q and %q", kid, prev.clientID, id)
		}
		isAdmin := adminSet[lowerID] || adminSet[owner]
		seenIDs[lowerID] = id
		byKID[kid] = keyEntry{clientID: id, owner: owner, isAdmin: isAdmin, pub: pub}
	}
	return &KeyRing{byKID: byKID}, nil
}

// Len returns the number of authorized keys in the ring.
func (kr *KeyRing) Len() int {
	if kr == nil {
		return 0
	}
	return len(kr.byKID)
}

// VerifiedHeader represents a pre-authenticated TEMO-Ed25519 header whose
// syntax, clock window, and key ID matched an authorized public key.
// Call VerifyBody after reading the request body to verify the signature.
type VerifiedHeader struct {
	ClientID string
	Owner    string
	IsAdmin  bool
	pub      ed25519.PublicKey
	ts       int64
	sig      []byte
}

// VerifyBody checks the Ed25519 signature over the canonical request and body digest.
func (vh *VerifiedHeader) VerifyBody(method, path string, body []byte) error {
	msg := CanonicalRequest(method, path, vh.ts, BodySHA256Hex(body))
	if !ed25519.Verify(vh.pub, msg, vh.sig) {
		return ErrAuthInvalid
	}
	return nil
}

// CheckHeader validates the Authorization header syntax, timestamp drift, and KeyID
// without reading the request body (preventing unauthenticated body-read DoS).
func (kr *KeyRing) CheckHeader(authHeader string, now time.Time) (*VerifiedHeader, error) {
	if kr == nil || len(kr.byKID) == 0 {
		return nil, ErrAuthInvalid
	}
	kid, ts, sig, err := ParseAuthHeader(authHeader)
	if err != nil {
		return nil, err
	}
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(MaxClockSkew.Seconds()) {
		return nil, ErrAuthExpired
	}
	entry, ok := kr.byKID[kid]
	if !ok {
		return nil, ErrAuthInvalid
	}
	return &VerifiedHeader{
		ClientID: entry.clientID,
		Owner:    entry.owner,
		IsAdmin:  entry.isAdmin,
		pub:      entry.pub,
		ts:       ts,
		sig:      sig,
	}, nil
}
