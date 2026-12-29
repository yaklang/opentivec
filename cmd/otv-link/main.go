// Command otv-link reads request logs and lists sources that share rare habits
// or belongings, with the reasons. See package link for what a result means.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/yaklang/opentivec/link"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "otv-link: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("otv-link", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logFile := fs.String("log", "", "request log (required)")
	format := fs.String("format", "combined", "log format: combined (nginx, Apache) or jsonl (one link.Request per line)")
	markers := fs.String("markers", "", "JSON object mapping each issued marker to the source it was issued to")
	public := fs.String("public", "", "file with public paths, names, payloads and hosts, one per line; never evidence")
	order := fs.String("order", "", "complete wordlist in scan order, one path per line; needed to detect relays")
	hosts := fs.String("site-hosts", "", "comma-separated hosts of this site")
	maxSources := fs.Int("max-sources", 0, "most sources a rare value may have (default 3)")
	minSources := fs.Int("min-sources", 0, "sources needed to judge what is rare (default 200)")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logFile == "" {
		return errors.New("-log is required")
	}

	opts := link.Options{MaxSources: *maxSources, MinSources: *minSources}
	if *hosts != "" {
		for _, h := range strings.Split(*hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				opts.SiteHosts = append(opts.SiteHosts, h)
			}
		}
	}
	if *markers != "" {
		data, err := os.ReadFile(*markers)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &opts.Markers); err != nil {
			return fmt.Errorf("%s: %w", *markers, err)
		}
	}
	if *public != "" {
		lines, err := readLines(*public)
		if err != nil {
			return err
		}
		opts.Public = withoutComments(lines)
	}
	if *order != "" {
		lines, err := readLines(*order)
		if err != nil {
			return err
		}
		lines = withoutComments(lines)
		for i, l := range lines {
			lines[i] = "/" + strings.TrimPrefix(l, "/")
		}
		opts.Orders = [][]string{lines}
	}

	parse := parseCombined
	switch *format {
	case "combined":
	case "jsonl":
		parse = parseJSON
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
	lines, err := readLines(*logFile)
	if err != nil {
		return err
	}
	requests := make([]link.Request, 0, len(lines))
	var skipped int
	for _, l := range lines {
		r, err := parse(l)
		if err != nil {
			skipped++
			continue
		}
		requests = append(requests, r)
	}
	if skipped > 0 {
		fmt.Fprintf(stderr, "otv-link: skipped %d of %d lines that are not requests in %s format\n", skipped, len(lines), *format)
	}
	if len(requests) == 0 {
		return fmt.Errorf("%s has no requests in %s format", *logFile, *format)
	}

	report := link.Analyze(requests, opts)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return write(stdout, report)
}

func write(out io.Writer, report link.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%d requests, %d sources, %d connected pairs\n", report.Requests, report.Sources, len(report.Pairs))
	for _, n := range report.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	for _, p := range report.Pairs {
		title := "something in common"
		if p.Relation == link.Likely {
			title = "likely linked"
		}
		fmt.Fprintf(&b, "\n%s  %s  %s\n", p.A, p.B, title)
		for _, e := range p.Evidence {
			fmt.Fprintf(&b, "  - %s\n", e.Text)
		}
		if p.Overlap {
			b.WriteString("  - against one person: both were active at the same time\n")
		}
	}
	// Logs carry whatever clients sent; keep control codes off the terminal.
	_, err := io.WriteString(out, strings.Map(func(r rune) rune {
		if r != '\n' && !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, b.String()))
	return err
}

func readLines(name string) ([]string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	r := bufio.NewReader(f) // not a Scanner, which gives up on long lines
	for {
		line, err := r.ReadString('\n')
		if l := strings.TrimSpace(line); l != "" {
			lines = append(lines, l)
		}
		if err == io.EOF {
			return lines, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func withoutComments(lines []string) []string {
	return slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "#") })
}

func parseJSON(line string) (link.Request, error) {
	var r link.Request
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		return r, err
	}
	if r.Source == "" || r.URI == "" || r.Time.IsZero() {
		return r, errors.New("source, uri and time are required")
	}
	return r, nil
}

var (
	combined = regexp.MustCompile(`^(\S+) \S+ .*?\[([^\]]+)\] "[A-Z-]+ (\S.*?)(?: HTTP/[0-9.]+)?" (\d{3}) `)
	escaped  = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}|\\["\\]`)
)

func parseCombined(line string) (link.Request, error) {
	m := combined.FindStringSubmatch(line + " ")
	if m == nil {
		return link.Request{}, errors.New("not a combined log line")
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	if err != nil {
		return link.Request{}, err
	}
	status, err := strconv.Atoi(m[4])
	if err != nil {
		return link.Request{}, err
	}
	uri := escaped.ReplaceAllStringFunc(m[3], func(s string) string {
		if s[1] != 'x' {
			return s[1:]
		}
		b, _ := strconv.ParseUint(s[2:], 16, 8)
		return string([]byte{byte(b)})
	})
	return link.Request{Time: at, Source: m[1], URI: uri, Status: status}, nil
}
