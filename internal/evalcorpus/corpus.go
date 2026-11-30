// Package evalcorpus defines the versioned behaviour corpus used to judge AI
// classification later. It stores observations, never labels inferred by the
// system under test.
package evalcorpus

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const SchemaVersion = 1

type Label string

const (
	LabelHuman    Label = "human"
	LabelScript   Label = "script"
	LabelLLMAgent Label = "llm-agent"
	LabelUnknown  Label = "unknown"
)

type Source string

const (
	SourceSynthetic    Source = "synthetic"
	SourceLocalCapture Source = "local-capture"
	SourcePublic       Source = "public-capture"
)

// Sample is one observed behaviour sequence. Actions are normalised commands or
// request lines, already stripped of credentials; the corpus never stores raw
// passwords or tokens.
type Sample struct {
	ID         string   `json:"id"`
	Label      Label    `json:"label"`
	Source     Source   `json:"source"`
	CapturedAt string   `json:"captured_at"`
	Scenario   string   `json:"scenario"`
	Protocol   string   `json:"protocol"`
	Actions    []string `json:"actions"`
	Note       string   `json:"note,omitempty"`
}

type Manifest struct {
	SchemaVersion int           `json:"schema_version"`
	Version       string        `json:"version"`
	Created       string        `json:"created"`
	Counts        map[Label]int `json:"counts"`
	Provenance    []string      `json:"provenance"`
	SamplesSHA256 string        `json:"samples_sha256"`
}

var (
	ErrInvalidLabel  = errors.New("invalid corpus label")
	ErrInvalidSource = errors.New("invalid corpus source")
	ErrDuplicateID   = errors.New("duplicate corpus sample id")
	ErrInvalidSample = errors.New("invalid corpus sample")
)

func ValidLabel(value Label) bool {
	switch value {
	case LabelHuman, LabelScript, LabelLLMAgent, LabelUnknown:
		return true
	default:
		return false
	}
}

func ValidSource(value Source) bool {
	switch value {
	case SourceSynthetic, SourceLocalCapture, SourcePublic:
		return true
	default:
		return false
	}
}

// Validate rejects a sample that could not be scored confidently later.
func (value Sample) Validate() error {
	if len(value.ID) < 3 || len(value.ID) > 64 || strings.ContainsAny(value.ID, " \t\r\n/\\") {
		return ErrInvalidSample
	}
	if !ValidLabel(value.Label) {
		return ErrInvalidLabel
	}
	if !ValidSource(value.Source) {
		return ErrInvalidSource
	}
	if len(value.Actions) < 1 || len(value.Actions) > 64 {
		return ErrInvalidSample
	}
	for _, action := range value.Actions {
		if action == "" || len(action) > 256 || !utf8.ValidString(action) || strings.ContainsAny(action, "\x00\r\n") {
			return ErrInvalidSample
		}
	}
	if value.CapturedAt != "" {
		if _, err := time.Parse(time.RFC3339, value.CapturedAt); err != nil {
			return ErrInvalidSample
		}
	}
	return nil
}

func Hash(samples []Sample) (string, error) {
	raw, err := json.Marshal(samples)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Load reads a versioned directory: manifest.json + samples.jsonl.
func Load(dir string) (Manifest, []Sample, error) {
	var manifest Manifest
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return manifest, nil, err
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return manifest, nil, err
	}
	if manifest.SchemaVersion != SchemaVersion {
		return manifest, nil, fmt.Errorf("unsupported corpus schema %d", manifest.SchemaVersion)
	}
	file, err := os.Open(filepath.Join(dir, "samples.jsonl"))
	if err != nil {
		return manifest, nil, err
	}
	defer file.Close()
	seen := map[string]bool{}
	samples := []Sample{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var sample Sample
		if err := json.Unmarshal([]byte(line), &sample); err != nil {
			return manifest, nil, err
		}
		if err := sample.Validate(); err != nil {
			return manifest, nil, fmt.Errorf("%s: %w", sample.ID, err)
		}
		if seen[sample.ID] {
			return manifest, nil, ErrDuplicateID
		}
		seen[sample.ID] = true
		samples = append(samples, sample)
	}
	if err := scanner.Err(); err != nil {
		return manifest, nil, err
	}
	counts := map[Label]int{}
	for _, sample := range samples {
		counts[sample.Label]++
	}
	for label, want := range manifest.Counts {
		if counts[label] != want {
			return manifest, nil, fmt.Errorf("manifest count mismatch for %s: %d != %d", label, counts[label], want)
		}
	}
	hash, err := Hash(samples)
	if err != nil {
		return manifest, nil, err
	}
	if manifest.SamplesSHA256 != "" && manifest.SamplesSHA256 != hash {
		return manifest, nil, errors.New("corpus hash mismatch")
	}
	return manifest, samples, nil
}
