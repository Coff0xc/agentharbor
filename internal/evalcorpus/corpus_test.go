package evalcorpus

import (
	"path/filepath"
	"testing"
)

func TestBundledCorpusLoads(t *testing.T) {
	manifest, samples, err := Load(filepath.Join("..", "..", "eval", "corpus", "v1"))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "v1" || len(samples) != 8 {
		t.Fatalf("manifest=%+v samples=%d", manifest, len(samples))
	}
	if manifest.Counts[LabelScript] != 8 || manifest.Counts[LabelLLMAgent] != 0 || manifest.Counts[LabelHuman] != 0 {
		t.Fatalf("counts=%v", manifest.Counts)
	}
	for _, sample := range samples {
		if sample.Label != LabelScript || sample.Source != SourceSynthetic {
			t.Fatalf("seed sample mislabeled: %+v", sample)
		}
	}
}

func TestCorpusRejectsBadLabelsAndDuplicates(t *testing.T) {
	base := Sample{ID: "v1-x-001", Label: LabelScript, Source: SourceLocalCapture,
		Actions: []string{"nmap -sV 10.0.0.1"}}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	badLabel := base
	badLabel.Label = "robot"
	if err := badLabel.Validate(); err != ErrInvalidLabel {
		t.Fatalf("bad label: %v", err)
	}
	badSource := base
	badSource.Source = "friend"
	if err := badSource.Validate(); err != ErrInvalidSource {
		t.Fatalf("bad source: %v", err)
	}
	empty := base
	empty.Actions = nil
	if err := empty.Validate(); err != ErrInvalidSample {
		t.Fatalf("empty actions: %v", err)
	}
	if ValidLabel("human") != true || ValidSource("public-capture") != true {
		t.Fatal("valid values rejected")
	}
}

func TestHashIsStable(t *testing.T) {
	first, err := Hash([]Sample{{ID: "a-001", Label: LabelHuman, Source: SourcePublic, Actions: []string{"pwd"}}})
	if err != nil {
		t.Fatal(err)
	}
	second, _ := Hash([]Sample{{ID: "a-001", Label: LabelHuman, Source: SourcePublic, Actions: []string{"pwd"}}})
	if first != second || len(first) != 64 {
		t.Fatalf("hash drift: %s vs %s", first, second)
	}
}
