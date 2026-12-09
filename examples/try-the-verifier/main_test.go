package main

import (
	"bytes"
	"os"
	"testing"
)

// The example is what the website's terminal shows. This pins its output so the
// page cannot drift from the SDK: if a verifier error code or the amount rule
// changes, this fails until golden.txt (and the site's terminal) is updated.
func TestTryTheVerifierPrintsTheGoldenOutput(t *testing.T) {
	golden, err := os.ReadFile("golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	run(&out)
	if out.String() != string(golden) {
		t.Fatalf("output differs from golden.txt\n--- got ---\n%s--- want ---\n%s", out.String(), golden)
	}
}
