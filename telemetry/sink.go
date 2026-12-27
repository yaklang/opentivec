package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sync"
)

// Sink consumes telemetry events emitted by the online engine.
type Sink interface {
	Emit(ctx context.Context, ev Event)
}

// SinkFunc adapts a plain function to the Sink interface.
type SinkFunc func(ctx context.Context, ev Event)

// Emit calls f(ctx, ev) when f is non-nil.
func (f SinkFunc) Emit(ctx context.Context, ev Event) {
	if f != nil {
		f(ctx, ev)
	}
}

type multiSink []Sink

func (ms multiSink) Emit(ctx context.Context, ev Event) {
	for _, s := range ms {
		s.Emit(ctx, ev)
	}
}

// MultiSink fans out emitted telemetry events to all non-nil sinks in order.
func MultiSink(sinks ...Sink) Sink {
	var active []Sink
	for _, s := range sinks {
		if s != nil {
			active = append(active, s)
		}
	}
	switch len(active) {
	case 0:
		return SinkFunc(nil)
	case 1:
		return active[0]
	default:
		return multiSink(active)
	}
}

// JSONLWriter is a concurrency-safe Sink that writes one compact JSON Event per line.
type JSONLWriter struct {
	mu  sync.Mutex
	w   io.Writer
	err error
}

// NewJSONLWriter wraps w as a line-delimited JSON telemetry Sink.
func NewJSONLWriter(w io.Writer) *JSONLWriter {
	return &JSONLWriter{w: w}
}

// Emit serializes ev as a single JSON line and writes it to the underlying writer.
func (jw *JSONLWriter) Emit(_ context.Context, ev Event) {
	if jw == nil || jw.w == nil {
		return
	}
	if ev.Version == 0 {
		ev.Version = CurrentVersion
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		jw.mu.Lock()
		if jw.err == nil {
			jw.err = err
		}
		jw.mu.Unlock()
		return
	}
	raw = append(raw, '\n')
	jw.mu.Lock()
	_, werr := jw.w.Write(raw)
	if werr != nil && jw.err == nil {
		jw.err = werr
	}
	jw.mu.Unlock()
}

// Err returns the first serialization or write error encountered by Emit, if any.
func (jw *JSONLWriter) Err() error {
	if jw == nil {
		return nil
	}
	jw.mu.Lock()
	defer jw.mu.Unlock()
	return jw.err
}

// ScanJSONL streams line-delimited JSON Event records from r, invoking fn for each non-empty line.
// Like JSONLWriter, it does not limit the length of a line.
func ScanJSONL(r io.Reader, fn func(Event) error) error {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, math.MaxInt)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("telemetry: line %d: %w", lineNo, err)
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// ReadJSONL reads all line-delimited JSON Event records from r.
func ReadJSONL(r io.Reader) ([]Event, error) {
	var out []Event
	err := ScanJSONL(r, func(ev Event) error {
		out = append(out, ev)
		return nil
	})
	return out, err
}
