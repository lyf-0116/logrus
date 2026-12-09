package logrus_test

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

const chainRegressTimeLayout = "2006-01-02 15:04:05.000000000"

var (
	errChainRegressGateway = errors.New("chain-regress: collector gateway unavailable")
	errChainRegressFirst   = errors.New("chain-regress: first hook failed")
	errChainRegressSecond  = errors.New("chain-regress: second failing hook")

	chainRegressIDRE   = regexp.MustCompile(`chain-regress-(\d{8})`)
	chainRegressTimeRE = regexp.MustCompile(`time="([^"]+)"`)
)

// chainRegressErrorHook always returns an error, simulating the flapping
// outbound collector that is registered before the audit sink.
type chainRegressErrorHook struct {
	calls atomic.Int64
}

func (h *chainRegressErrorHook) Levels() []logrus.Level { return logrus.AllLevels }

func (h *chainRegressErrorHook) Fire(*logrus.Entry) error {
	h.calls.Add(1)
	return errChainRegressGateway
}

// chainRegressCountHook records every invocation as a successful sibling.
type chainRegressCountHook struct {
	calls atomic.Int64
}

func (h *chainRegressCountHook) Levels() []logrus.Level { return logrus.AllLevels }

func (h *chainRegressCountHook) Fire(*logrus.Entry) error {
	h.calls.Add(1)
	return nil
}

// chainRegressFileHook formats the entry exactly like the stock writer hook
// and appends one complete line to the audit file.
type chainRegressFileHook struct {
	file *os.File
}

func (h *chainRegressFileHook) Levels() []logrus.Level { return logrus.AllLevels }

func (h *chainRegressFileHook) Fire(entry *logrus.Entry) error {
	line, err := entry.Bytes()
	if err != nil {
		return err
	}
	_, err = h.file.Write(line)
	return err
}

// chainRegressOrderHook appends its name to a shared order slice.
type chainRegressOrderHook struct {
	name  string
	err   error
	order *[]string
	mu    *sync.Mutex
}

func (h *chainRegressOrderHook) Levels() []logrus.Level { return logrus.AllLevels }

func (h *chainRegressOrderHook) Fire(*logrus.Entry) error {
	h.mu.Lock()
	*h.order = append(*h.order, h.name)
	h.mu.Unlock()
	return h.err
}

func chainRegressAuditFile(t *testing.T) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("create audit file: %v", err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func chainRegressRunConcurrent(t *testing.T, logger *logrus.Logger, total, workers int) {
	t.Helper()
	var nextID atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				id := nextID.Add(1) - 1
				if id >= int64(total) {
					return
				}
				logger.Infof("chain-regress-%08d event", id)
			}
		}()
	}
	wg.Wait()
}

func chainRegressReadLines(t *testing.T, file *os.File) [][]byte {
	t.Helper()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek audit file: %v", err)
	}
	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

// TestHookChainResilienceAfterError proves that a failing first hook does not
// stop the audit sink or any later sibling hook, and that every record is
// persisted exactly once under concurrent producers with continuous errors.
func TestHookChainResilienceAfterError(t *testing.T) {
	const total, workers = 4000, 8

	auditFile := chainRegressAuditFile(t)
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	logger.SetFormatter(&logrus.TextFormatter{
		TimestampFormat: chainRegressTimeLayout,
		DisableColors:   true,
	})

	collector := &chainRegressErrorHook{}
	audit := &chainRegressFileHook{file: auditFile}
	sibling := &chainRegressCountHook{}
	logger.AddHook(collector)
	logger.AddHook(audit)
	logger.AddHook(sibling)

	chainRegressRunConcurrent(t, logger, total, workers)

	if got := collector.calls.Load(); got != total {
		t.Fatalf("collector calls = %d, want %d", got, total)
	}
	if got := sibling.calls.Load(); got != total {
		t.Fatalf("sibling hook calls = %d, want %d", got, total)
	}

	lines := chainRegressReadLines(t, auditFile)
	if len(lines) != total {
		t.Fatalf("audit lines = %d, want %d", len(lines), total)
	}
	seen := make(map[int]int, total)
	for _, line := range lines {
		match := chainRegressIDRE.FindSubmatch(line)
		if match == nil {
			t.Fatalf("audit line missing record id: %q", line)
		}
		id, err := strconv.Atoi(string(match[1]))
		if err != nil {
			t.Fatalf("bad record id: %v", err)
		}
		seen[id]++
	}
	if len(seen) != total {
		t.Fatalf("distinct records = %d, want %d", len(seen), total)
	}
	for id, count := range seen {
		if count != 1 {
			t.Fatalf("record %08d persisted %d times, want exactly once", id, count)
		}
	}
}

// TestLevelHooksFireContinuesAndJoinsErrors checks the hook-table dispatch
// loop itself: every hook runs in registration order and all errors are
// aggregated (and remain reachable via errors.Is).
func TestLevelHooksFireContinuesAndJoinsErrors(t *testing.T) {
	var order []string
	var orderMu sync.Mutex
	hooks := logrus.LevelHooks{}
	hooks.Add(&chainRegressOrderHook{name: "failing-first", err: errChainRegressFirst, order: &order, mu: &orderMu})
	hooks.Add(&chainRegressOrderHook{name: "healthy-middle", order: &order, mu: &orderMu})
	hooks.Add(&chainRegressOrderHook{name: "failing-second", err: errChainRegressSecond, order: &order, mu: &orderMu})
	hooks.Add(&chainRegressOrderHook{name: "healthy-last", order: &order, mu: &orderMu})

	err := hooks.Fire(logrus.InfoLevel, &logrus.Entry{})
	if err == nil {
		t.Fatal("Fire returned nil, want joined hook errors")
	}
	if !errors.Is(err, errChainRegressFirst) || !errors.Is(err, errChainRegressSecond) {
		t.Fatalf("joined error %v does not preserve both hook errors", err)
	}
	wantOrder := []string{"failing-first", "healthy-middle", "failing-second", "healthy-last"}
	if len(order) != len(wantOrder) {
		t.Fatalf("hook execution order = %v, want %v", order, wantOrder)
	}
	for i := range wantOrder {
		if order[i] != wantOrder[i] {
			t.Fatalf("hook execution order = %v, want %v", order, wantOrder)
		}
	}
}

// TestConcurrentAuditOrderMatchesTimestamps verifies that under high
// concurrency the physical line order in the audit file never contradicts
// the embedded timestamp order, for both built-in formatters.
func TestConcurrentAuditOrderMatchesTimestamps(t *testing.T) {
	cases := []struct {
		name     string
		format   string
		formatFn func() logrus.Formatter
	}{
		{
			name:   "text",
			format: "text",
			formatFn: func() logrus.Formatter {
				return &logrus.TextFormatter{
					TimestampFormat: chainRegressTimeLayout,
					DisableColors:   true,
				}
			},
		},
		{
			name:   "json",
			format: "json",
			formatFn: func() logrus.Formatter {
				return &logrus.JSONFormatter{TimestampFormat: chainRegressTimeLayout}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const total, workers = 3000, 16
			auditFile := chainRegressAuditFile(t)
			logger := logrus.New()
			logger.SetOutput(io.Discard)
			logger.SetFormatter(tc.formatFn())
			logger.AddHook(&chainRegressFileHook{file: auditFile})

			chainRegressRunConcurrent(t, logger, total, workers)
			lines := chainRegressReadLines(t, auditFile)
			if len(lines) != total {
				t.Fatalf("audit lines = %d, want %d", len(lines), total)
			}

			timestamps := make([]int64, 0, total)
			for _, line := range lines {
				var text string
				if tc.format == "json" {
					var entry map[string]any
					if err := json.Unmarshal(line, &entry); err != nil {
						t.Fatalf("invalid json line %q: %v", line, err)
					}
					value, ok := entry["time"].(string)
					if !ok {
						t.Fatalf("json line missing time: %s", line)
					}
					text = value
				} else {
					match := chainRegressTimeRE.FindSubmatch(line)
					if match == nil {
						t.Fatalf("text line missing time: %q", line)
					}
					text = string(match[1])
				}
				parsed, err := time.Parse(chainRegressTimeLayout, text)
				if err != nil {
					t.Fatalf("parse timestamp %q: %v", text, err)
				}
				timestamps = append(timestamps, parsed.UnixNano())
			}

			if inversions := chainRegressCountInversions(timestamps); inversions != 0 {
				t.Fatalf("audit file has %d timestamp inversion pairs; line order contradicts timestamps", inversions)
			}
		})
	}
}

// chainRegressCountInversions counts strict inversion pairs with a Fenwick
// tree over compressed timestamp ranks.
func chainRegressCountInversions(values []int64) int64 {
	sorted := append([]int64(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	rank := make(map[int64]int, len(sorted))
	for _, value := range sorted {
		if _, ok := rank[value]; !ok {
			rank[value] = len(rank) + 1
		}
	}
	bit := make([]int, len(rank)+1)
	add := func(index int) {
		for index < len(bit) {
			bit[index]++
			index += index & -index
		}
	}
	prefixSum := func(index int) int {
		sum := 0
		for index > 0 {
			sum += bit[index]
			index -= index & -index
		}
		return sum
	}
	var inversions int64
	for i := len(values) - 1; i >= 0; i-- {
		r := rank[values[i]]
		inversions += int64(prefixSum(r - 1))
		add(r)
	}
	return inversions
}
