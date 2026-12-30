package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCombinedLog(t *testing.T) {
	r, err := parseCombined(`203.0.113.7 - - [30/Dec/2026:06:00:00 +0800] "GET /s?q=\x22a\x22 HTTP/1.1" 404 12 "-" "curl/8.5.0"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "203.0.113.7" || r.Method != "GET" || r.URI != `/s?q="a"` || r.Status != 404 || r.Referer != "" || r.Time.Unix() != 1798581600 {
		t.Fatalf("got %+v", r)
	}
	r2, err := parseCombined(`198.51.100.9 - - [30/Dec/2026:06:00:00 +0800] "HEAD /data.gz HTTP/1.1" 200 0 "https://lab.example/list?q=\x22x\x22" "curl/8.5.0"`)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Method != "HEAD" || r2.Referer != `https://lab.example/list?q="x"` {
		t.Fatalf("got %+v", r2)
	}
	// Escaped quote inside URI must not trick the parser into reading a spoofed status code.
	r3, err := parseCombined(`198.51.100.9 - - [30/Dec/2026:06:00:00 +0800] "GET /secret\" 200 1 HTTP/1.1" 404 12 "-" "-"`)
	if err != nil || r3.Status != 404 || r3.URI != `/secret" 200 1` {
		t.Fatalf("escaped quote URI: got %+v, err=%v", r3, err)
	}
	if _, err := parseCombined(`203.0.113.7 - - [30/Dec/2026:06:00:00 +0800] "GET / HTTP/1.1" 2000 12 "-" "-"`); err == nil {
		t.Fatal("accepted a 4-digit status code")
	}
	if _, err := parseCombined(`203.0.113.7 - - [30/Dec/2026:06:00:00 +0800] "GET  HTTP/1.1" 200 12 "-" "-"`); err == nil {
		t.Fatal("accepted an empty URI")
	}
	if _, err := parseCombined("not a log line"); err == nil {
		t.Fatal("accepted a line that is not a request")
	}
}

func TestReadLinesTakesLongLines(t *testing.T) {
	name := filepath.Join(t.TempDir(), "long")
	if err := os.WriteFile(name, []byte("# list\n"+strings.Repeat("a", 17<<20)+"\nlast"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := readLines(name)
	if err != nil || len(lines) != 3 {
		t.Fatalf("got %d lines, %v", len(lines), err)
	}
	if got := withoutComments(lines); len(got) != 2 {
		t.Fatalf("got %d lines without comments", len(got))
	}
}

func TestRunExplainsTheConnection(t *testing.T) {
	var log strings.Builder
	line := func(ip, uri string) {
		fmt.Fprintf(&log, "%s - - [30/Dec/2026:06:00:00 +0800] \"GET %s HTTP/1.1\" 200 12 \"-\" \"-\"\n", ip, uri)
	}
	for i := range 250 {
		line(fmt.Sprintf("10.0.%d.1", i), "/api/user?token=1")
	}
	line("198.51.100.1", "/api/user?tokne=1")
	line("203.0.113.2", "/api/user?tokne=\x1b[31m")
	log.WriteString("garbage\n")
	name := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(name, []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"-log", name}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.1  203.0.113.2  something in common", "/api/user?tokne", "2 of 252 sources"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, stdout.String())
		}
	}
	if !strings.Contains(stderr.String(), "skipped 1 of 253 lines") {
		t.Errorf("skipped lines not reported: %q", stderr.String())
	}
	if err := run([]string{"-log", name, "-format", "jsonl"}, &stdout, &stderr); err == nil {
		t.Error("a log in the wrong format was accepted")
	}
}
