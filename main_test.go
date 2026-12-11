package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestCanonicalSortsKeysAndDoesNotEscapeMarkup(t *testing.T) {
	got, err := canonical(map[string]any{
		"b": json.Number("1"),
		"a": "<tag>",
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":"<tag>","b":1}`
	if got != want {
		t.Fatalf("canonical = %s", got)
	}
}

func TestCanonicalMatchesJavaScriptVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name string `json:"name"`
		Raw  string `json:"raw"`
		Want string `json:"want"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 10 {
		t.Fatalf("vectors = %d", len(vectors))
	}
	for _, vector := range vectors {
		dec := json.NewDecoder(bytes.NewReader([]byte(vector.Raw)))
		dec.UseNumber()
		var value any
		if err := dec.Decode(&value); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		got, err := canonical(value)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if got != vector.Want {
			t.Fatalf("%s\n got %s\nwant %s", vector.Name, got, vector.Want)
		}
	}
}

func TestIssuerKeyIDWidth(t *testing.T) {
	pub := make([]byte, 32)
	pub[0] = 1
	id := issuerKeyID(pub)
	if len(id) != len("ed25519:")+16 {
		t.Fatalf("key id %s", id)
	}
}
