package evidence

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

var (
	credentialPattern    = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|authorization)(\s*[:=]\s*)([^\s&;]+)`)
	urlCredentialPattern = regexp.MustCompile(`(?i)(https?://)[^\s/@]+:[^\s/@]+@`)
	urlPattern           = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
)

func Redact(value string) string {
	value = credentialPattern.ReplaceAllString(value, `${1}${2}[redacted]`)
	value = urlCredentialPattern.ReplaceAllString(value, `${1}[redacted]@`)
	return clip(value, 2048)
}

func clip(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	raw := []byte(strings.ToValidUTF8(value, "\uFFFD"))
	if len(raw) <= limit {
		return string(raw)
	}
	raw = raw[:limit]
	for len(raw) > 0 {
		r, size := utf8.DecodeLastRune(raw)
		if r != utf8.RuneError || size > 1 {
			break
		}
		raw = raw[:len(raw)-1]
	}
	return string(raw)
}

func Capture(key, peer, protocol, summary, raw string, eventID uuid.UUID, sensorID string, terminal *model.TerminalCapture) (string, error) {
	if key == "" {
		return "", nil
	}
	indicators := []string{}
	seen := map[string]bool{}
	prefix := raw
	if len(prefix) > 16384 {
		prefix = prefix[:16384]
	}
	for _, match := range urlPattern.FindAllString(prefix, -1) {
		parsed, err := url.Parse(match)
		if err != nil || parsed.Hostname() == "" || len(parsed.Hostname()) > 253 || seen[parsed.Hostname()] {
			continue
		}
		seen[parsed.Hostname()] = true
		indicators = append(indicators, parsed.Hostname())
		if len(indicators) == 10 {
			break
		}
	}
	safeSummary := Redact(summary)
	version := 1
	safeTerminal := terminal
	if terminal != nil {
		version = 2
		safeSummary = clip(safeSummary, 256)
		copy := *terminal
		copy.CWD = clip(Redact(copy.CWD), 256)
		copy.Stdin = clip(Redact(copy.Stdin), 1024)
		copy.Stdout = Redact(copy.Stdout)
		copy.Stderr = Redact(copy.Stderr)
		safeTerminal = &copy
	}
	sum := sha256.Sum256([]byte(raw))
	value := model.Evidence{
		Version: version, EventID: eventID, SensorID: sensorID,
		ObservedAt: model.Epoch(time.Now()), PeerIP: peer, Protocol: protocol,
		Summary: safeSummary, InputSHA256: hex.EncodeToString(sum[:]), Indicators: indicators,
		Terminal: safeTerminal,
	}
	if err := value.Validate(); err != nil {
		return "", err
	}
	body, err := marshalBounded(value)
	if err != nil {
		return "", err
	}
	cryptoKey, err := fernet.ParseKey(key)
	if err != nil {
		return "", err
	}
	sealed, err := cryptoKey.Encrypt(body)
	if err != nil {
		return "", err
	}
	if len(sealed) > 14336 {
		return "", errors.New("evidence exceeds encrypted envelope limit")
	}
	return sealed, nil
}

func marshalBounded(value model.Evidence) ([]byte, error) {
	// Fernet adds 57 bytes plus PKCS#7 padding before base64. A 10687-byte
	// JSON document fits the existing 14336-byte observation envelope.
	const maximumJSON = 10687
	const clipped = " [capture text clipped]"
	body, err := json.Marshal(value)
	if err != nil || len(body) <= maximumJSON {
		return body, err
	}
	value.Summary = clip(value.Summary, 2048-len(clipped)) + clipped
	if value.Terminal != nil {
		copy := *value.Terminal
		value.Terminal = &copy
	}
	for {
		body, err = json.Marshal(value)
		if err != nil || len(body) <= maximumJSON {
			return body, err
		}
		summary := strings.TrimSuffix(value.Summary, clipped)
		fields := []*string{&summary}
		if value.Terminal != nil {
			fields = append(fields, &value.Terminal.Stdin, &value.Terminal.Stdout, &value.Terminal.Stderr)
		}
		largest, largestSize := fields[0], 0
		for _, field := range fields {
			encoded, marshalErr := json.Marshal(*field)
			if marshalErr != nil {
				return nil, marshalErr
			}
			if len(encoded) > largestSize {
				largest, largestSize = field, len(encoded)
			}
		}
		if len(*largest) == 0 {
			return nil, errors.New("evidence metadata exceeds envelope limit")
		}
		*largest = clip(*largest, len(*largest)/2)
		value.Summary = summary + clipped
		if value.Terminal != nil && (largest == &value.Terminal.Stdout || largest == &value.Terminal.Stderr) {
			value.Terminal.OutputTruncated = true
		}
	}
}

func Open(key, sealed string) (model.Evidence, error) {
	cryptoKey, err := fernet.ParseKey(key)
	if err != nil {
		return model.Evidence{}, err
	}
	plaintext, err := cryptoKey.Decrypt(sealed)
	if err != nil {
		return model.Evidence{}, err
	}
	var value model.Evidence
	decoder := json.NewDecoder(strings.NewReader(string(plaintext)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return model.Evidence{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return model.Evidence{}, errors.New("trailing evidence document")
	}
	if err := value.Validate(); err != nil {
		return model.Evidence{}, err
	}
	return value, nil
}

type SignedReport struct {
	Payload            map[string]any `json:"payload"`
	SHA256             string         `json:"sha256"`
	Signature          string         `json:"signature"`
	SignatureAlgorithm string         `json:"signature_algorithm"`
}

// MarshalJSON preserves the exact numeric types covered by the signature.
func (value SignedReport) MarshalJSON() ([]byte, error) {
	payload, err := canonical.Marshal(value.Payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Payload            json.RawMessage `json:"payload"`
		SHA256             string          `json:"sha256"`
		Signature          string          `json:"signature"`
		SignatureAlgorithm string          `json:"signature_algorithm"`
	}{payload, value.SHA256, value.Signature, value.SignatureAlgorithm})
}

func SignReport(key []byte, payload map[string]any) (SignedReport, error) {
	body, err := canonical.Marshal(payload)
	if err != nil {
		return SignedReport{}, err
	}
	sum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("investigation-v1:"))
	mac.Write(body)
	return SignedReport{
		Payload: payload, SHA256: hex.EncodeToString(sum[:]),
		Signature: hex.EncodeToString(mac.Sum(nil)), SignatureAlgorithm: "HMAC-SHA256",
	}, nil
}

func VerifyReport(key []byte, report SignedReport) bool {
	if report.Payload["format"] != "agentharbor-investigation-v1" ||
		report.SignatureAlgorithm != "HMAC-SHA256" {
		return false
	}
	expected, err := SignReport(key, report.Payload)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(report.SHA256), []byte(expected.SHA256)) &&
		hmac.Equal([]byte(report.Signature), []byte(expected.Signature))
}
