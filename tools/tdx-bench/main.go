package main

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	phaseTotal = iota
	phaseChallenge
	phaseKeygen
	phaseQuote
	phaseVerify
	phaseResource
	phaseDecrypt
	phaseCount
)

var names = [phaseCount]string{"total", "challenge", "keygen", "quote", "verify", "resource", "decrypt"}

type phases [phaseCount]time.Duration

type settings struct {
	scenario, group, host, baseURL, resource, policyID, quoteMode, keyAlgorithm string
	startAt, rawPath, outPath, expectedFile                                     string
	concurrency, repeat, count, corpus, prepConcurrency                         int
	duration, warmup, timeout                                                   time.Duration
	noCCEL, freshKey, noReuse, quoteDiagnostics, deferDecrypt                   bool
}

func parseFlags() (settings, error) {
	var s settings
	flag.StringVar(&s.scenario, "scenario", "as-fresh", "quote, as-challenge, as-verify, as-verify-challenge, as-fresh, kbs-auth, kbs-attest, kbs-full, kbs-session, kbs-bearer, kbs-verify, or kbs-verify-get")
	flag.StringVar(&s.group, "group", "default", "benchmark configuration label")
	flag.StringVar(&s.host, "host", "tdx-client", "sanitized client label")
	flag.StringVar(&s.baseURL, "url", "", "isolated AS/KBS base URL, optionally with gateway prefix")
	flag.StringVar(&s.resource, "resource", "/kbs/v0/resource/default/keys/perf-32", "KBS fixture path relative to the base URL")
	flag.StringVar(&s.policyID, "policy", "default", "AS policy identifier")
	flag.StringVar(&s.quoteMode, "quote-mode", "ioctl", "TDX quote transport: ioctl or tsm")
	flag.StringVar(&s.keyAlgorithm, "key-algorithm", algEC, "KBS JWE key algorithm: ECDH-ES+A256KW or RSA-OAEP-256")
	flag.StringVar(&s.startAt, "start-at", "", "scheduled measurement start in RFC3339 format, after warmup")
	flag.StringVar(&s.rawPath, "raw", "", "optional per-operation CSV path; .gz enables gzip")
	flag.StringVar(&s.outPath, "out", "", "JSON summary path; defaults to stdout")
	flag.StringVar(&s.expectedFile, "expected-file", "", "expected synthetic resource bytes; defaults to the benchmark's 32 byte fixture")
	flag.IntVar(&s.concurrency, "concurrency", 1, "closed-loop workers per client")
	flag.IntVar(&s.repeat, "repeat", 1, "run repetition label")
	flag.IntVar(&s.count, "count", 0, "fixed operations per worker; overrides duration, useful for cold one-shot")
	flag.IntVar(&s.corpus, "corpus", 32, "authentic quotes to prepare outside an as-verify measurement")
	flag.IntVar(&s.prepConcurrency, "prep-concurrency", 12, "parallel workers preparing unique server challenges and quotes")
	flag.DurationVar(&s.duration, "duration", 20*time.Second, "measurement window")
	flag.DurationVar(&s.warmup, "warmup", 3*time.Second, "closed-loop warmup before measurement")
	flag.DurationVar(&s.timeout, "timeout", 15*time.Second, "per HTTP request deadline")
	flag.BoolVar(&s.noCCEL, "no-ccel", false, "exclude the firmware event log from evidence")
	flag.BoolVar(&s.freshKey, "fresh-key", false, "generate a new TEE key for every fresh KBS attestation")
	flag.BoolVar(&s.noReuse, "no-keepalive", false, "disable HTTP connection reuse")
	flag.BoolVar(&s.quoteDiagnostics, "quote-diagnostics", false, "record sanitized quote collection stages and system error codes")
	flag.BoolVar(&s.deferDecrypt, "defer-decrypt", false, "authenticate and decrypt all collected JWE responses after measurement")
	flag.Parse()
	if s.concurrency < 1 || s.repeat < 1 || s.count < 0 || s.duration <= 0 || s.warmup < 0 || s.timeout <= 0 || s.corpus < 1 || s.prepConcurrency < 1 {
		return s, errors.New("invalid concurrency, repeat, count, corpus or time limits")
	}
	switch s.scenario {
	case "quote", "as-challenge", "as-verify", "as-verify-challenge", "as-fresh", "kbs-auth", "kbs-attest", "kbs-full", "kbs-session", "kbs-bearer", "kbs-verify", "kbs-verify-get":
	default:
		return s, errors.New("unknown scenario")
	}
	if s.scenario != "quote" {
		u, err := url.Parse(s.baseURL)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
			return s, errors.New("--url requires an HTTP(S) base URL")
		}
	}
	if s.quoteMode != "ioctl" && s.quoteMode != "tsm" {
		return s, errors.New("--quote-mode must be ioctl or tsm")
	}
	if s.keyAlgorithm != algEC && s.keyAlgorithm != algRSA {
		return s, errors.New("unsupported KBS key algorithm")
	}
	if s.freshKey && s.scenario != "kbs-attest" && s.scenario != "kbs-full" {
		return s, errors.New("--fresh-key applies to kbs-attest and kbs-full")
	}
	if s.preparedProof() && (s.count < 1 || s.warmup != 0) {
		return s, errors.New("prepared proof scenarios require --count per worker and --warmup 0")
	}
	if s.count > math.MaxInt/s.concurrency {
		return s, errors.New("count multiplied by concurrency exceeds the integer range")
	}
	if s.deferDecrypt && !s.getsResource() {
		return s, errors.New("--defer-decrypt requires a scenario that fetches a resource")
	}
	return s, nil
}

func (s settings) preparedKBS() bool {
	return s.scenario == "kbs-verify" || s.scenario == "kbs-verify-get"
}

func (s settings) preparedProof() bool {
	return s.preparedKBS() || s.scenario == "as-verify-challenge"
}

func (s settings) getsResource() bool {
	return s.scenario == "kbs-full" || s.scenario == "kbs-session" || s.scenario == "kbs-bearer" || s.scenario == "kbs-verify-get"
}

type worker struct {
	b        *benchmark
	index    int
	seq      int
	key      *teeKey
	session  *preparedSession
	prepared []*preparedAttestation
	asBodies [][]byte
	pending  *pendingResource
}

func (w *worker) operation(ctx context.Context) (p phases, err error) {
	w.pending = nil
	start := time.Now()
	defer func() { p[phaseTotal] = time.Since(start) }()
	b := w.b
	switch b.scenario {
	case "quote":
		data, err := randomReportData()
		if err != nil {
			return p, err
		}
		start := time.Now()
		_, err = b.quote(data)
		p[phaseQuote] = time.Since(start)
		return p, err
	case "as-challenge", "as-fresh":
		start := time.Now()
		token, err := b.asChallenge(ctx)
		p[phaseChallenge] = time.Since(start)
		if err != nil || b.scenario == "as-challenge" {
			return p, err
		}
		body, err := b.asEvidence(token, &p)
		if err != nil {
			return p, err
		}
		start = time.Now()
		err = b.asAttest(ctx, body)
		p[phaseVerify] = time.Since(start)
		return p, err
	case "as-verify-challenge":
		body := w.asBodies[w.seq]
		w.seq++
		start := time.Now()
		err := b.asAttest(ctx, body)
		p[phaseVerify] = time.Since(start)
		return p, err
	case "as-verify":
		w.seq++
		body := b.pool[(w.seq+w.index)%len(b.pool)]
		start := time.Now()
		err := b.asAttest(ctx, body)
		p[phaseVerify] = time.Since(start)
		return p, err
	case "kbs-auth":
		_, _, err := b.kbsChallenge(ctx, &p)
		return p, err
	case "kbs-attest", "kbs-full":
		s, err := b.kbsAttest(ctx, w.key, &p)
		if err != nil || b.scenario == "kbs-attest" {
			return p, err
		}
		err = b.kbsGet(ctx, s, false, &p, &w.pending)
		return p, err
	case "kbs-verify", "kbs-verify-get":
		prepared := w.prepared[w.seq]
		w.seq++
		s, err := b.kbsSubmit(ctx, prepared, &p)
		if err != nil || b.scenario == "kbs-verify" {
			return p, err
		}
		return p, b.kbsGet(ctx, s, false, &p, &w.pending)
	case "kbs-session", "kbs-bearer":
		err := b.kbsGet(ctx, w.session, b.scenario == "kbs-bearer", &p, &w.pending)
		return p, err
	}
	panic("unvalidated scenario")
}

func loadCCEL() (*string, error) {
	raw, err := os.ReadFile("/sys/firmware/acpi/tables/data/CCEL")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Alibaba Cloud attester-go's eventlog layout: Spec ID Event then TCG2
	// records, terminated with all-one bytes. Trim the firmware zero fill.
	le := binary.LittleEndian
	pos := 32
	if len(raw) < pos || le.Uint32(raw[4:]) != 3 {
		return nil, errors.New("CCEL has an invalid Spec ID Event")
	}
	pos += int(le.Uint32(raw[28:]))
	for {
		if pos+8 > len(raw) {
			return nil, errors.New("CCEL has no end marker")
		}
		if marker := le.Uint64(raw[pos:]); marker == 0 || marker == ^uint64(0) {
			log := append([]byte(nil), raw[:pos]...)
			log = binary.LittleEndian.AppendUint64(log, ^uint64(0))
			s := base64.StdEncoding.EncodeToString(log)
			return &s, nil
		}
		pos += 8
		if pos+4 > len(raw) {
			return nil, errors.New("truncated CCEL digest count")
		}
		digests := int(le.Uint32(raw[pos:]))
		pos += 4
		for range digests {
			if pos+2 > len(raw) {
				return nil, errors.New("truncated CCEL digest algorithm")
			}
			alg := le.Uint16(raw[pos:])
			pos += 2
			switch alg {
			case 0xb, 0x12:
				pos += 32
			case 0xc:
				pos += 48
			case 0xd:
				pos += 64
			default:
				return nil, fmt.Errorf("unsupported CCEL digest algorithm 0x%x", alg)
			}
		}
		if pos+4 > len(raw) {
			return nil, errors.New("truncated CCEL event size")
		}
		pos += 4 + int(le.Uint32(raw[pos:]))
	}
}

type sample struct {
	finished time.Duration
	err      string
	phases   phases
	pending  *pendingResource
}

type phaseSummary struct {
	Count int     `json:"count"`
	Mean  float64 `json:"mean_ms"`
	P50   float64 `json:"p50_ms"`
	P95   float64 `json:"p95_ms"`
	P99   float64 `json:"p99_ms"`
	Max   float64 `json:"max_ms"`
}

type summary struct {
	Schema        int                     `json:"schema"`
	Scenario      string                  `json:"scenario"`
	Group         string                  `json:"group"`
	Host          string                  `json:"host"`
	Concurrency   int                     `json:"concurrency"`
	Repeat        int                     `json:"repeat"`
	Started       time.Time               `json:"started_at"`
	Elapsed       float64                 `json:"elapsed_s"`
	Operations    int                     `json:"operations"`
	OK            int                     `json:"ok"`
	Failed        int                     `json:"failed"`
	OutsideWindow int                     `json:"finished_after_window"`
	Throughput    float64                 `json:"throughput_ops_s"`
	ErrorCounts   map[string]int          `json:"error_counts"`
	Phases        map[string]phaseSummary `json:"phases"`
	QuoteMode     string                  `json:"quote_mode,omitempty"`
	EventLog      bool                    `json:"event_log"`
	KeyAlgorithm  string                  `json:"key_algorithm,omitempty"`
	KeepAlive     bool                    `json:"keepalive"`
	FreshKey      bool                    `json:"fresh_key,omitempty"`
	PayloadSize   int                     `json:"payload_bytes,omitempty"`
	Corpus        int                     `json:"corpus_size,omitempty"`
	PrepWorkers   int                     `json:"prep_concurrency,omitempty"`
	PreparationS  float64                 `json:"preparation_s,omitempty"`
	DeferredJWE   bool                    `json:"deferred_decrypt,omitempty"`
	Measurement   string                  `json:"measurement"`
	WarmupS       float64                 `json:"warmup_s"`
	ClientCPUs    int                     `json:"client_cpus"`
}

func stats(values []time.Duration) phaseSummary {
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	n := len(values)
	var sum time.Duration
	for _, value := range values {
		sum += value
	}
	percentile := func(p float64) float64 {
		return float64(values[int(math.Ceil(float64(n)*p))-1]) / float64(time.Millisecond)
	}
	return phaseSummary{n, float64(sum) / float64(n) / float64(time.Millisecond), percentile(0.50), percentile(0.95), percentile(0.99), percentile(1)}
}

func writeRaw(path string, results [][]sample) (err error) {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	var writer io.Writer = file
	if strings.HasSuffix(path, ".gz") {
		zip := gzip.NewWriter(file)
		defer func() { err = errors.Join(err, zip.Close()) }()
		writer = zip
	}
	csv := csv.NewWriter(writer)
	if err := csv.Write([]string{"finished_s", "success", "error", "total_us", "challenge_us", "keygen_us", "quote_us", "verify_us", "resource_us", "decrypt_us"}); err != nil {
		return err
	}
	var row [3 + phaseCount]string
	for _, workerSamples := range results {
		for _, s := range workerSamples {
			row[0] = strconv.FormatFloat(s.finished.Seconds(), 'f', 6, 64)
			row[1] = strconv.FormatBool(s.err == "")
			row[2] = s.err
			for phase, duration := range s.phases {
				row[3+phase] = ""
				if duration != 0 {
					row[3+phase] = strconv.FormatFloat(float64(duration)/float64(time.Microsecond), 'f', 3, 64)
				}
			}
			if err := csv.Write(row[:]); err != nil {
				return err
			}
		}
	}
	csv.Flush()
	return csv.Error()
}

func (b *benchmark) prepareCorpus(prepare func(context.Context, int, int) error) error {
	total := b.concurrency * b.count
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var pool sync.WaitGroup
	var identifyFirstError sync.Once
	var firstError error
	var next atomic.Int64
	for range min(b.prepConcurrency, total) {
		pool.Go(func() {
			for ctx.Err() == nil {
				slot := int(next.Add(1) - 1)
				if slot >= total {
					return
				}
				if err := prepare(ctx, slot%b.concurrency, slot/b.concurrency); err != nil {
					identifyFirstError.Do(func() {
						firstError = fmt.Errorf("prepare unique corpus slot %d of %d: %w", slot+1, total, err)
						cancel()
					})
					return
				}
			}
		})
	}
	pool.Wait()
	return firstError
}

func (b *benchmark) prepareASCorpus(workers []worker) error {
	for i := range workers {
		workers[i].asBodies = make([][]byte, b.count)
	}
	nonces := make([]string, b.concurrency*b.count)
	if err := b.prepareCorpus(func(ctx context.Context, i, j int) error {
		token, err := b.asChallenge(ctx)
		if err != nil {
			return err
		}
		nonce, err := challengeNonce(token)
		if err != nil {
			return err
		}
		body, err := b.asEvidence(token, new(phases))
		if err != nil {
			return err
		}
		workers[i].asBodies[j] = body
		nonces[j*b.concurrency+i] = nonce
		return nil
	}); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(nonces))
	for _, nonce := range nonces {
		if _, duplicate := seen[nonce]; duplicate {
			return errors.New("prepared AS corpus contains a duplicate JWT nonce")
		}
		seen[nonce] = struct{}{}
	}
	return nil
}

func (b *benchmark) prepareKBSCorpus(workers []worker) error {
	for i := range workers {
		workers[i].prepared = make([]*preparedAttestation, b.count)
	}
	if err := b.prepareCorpus(func(ctx context.Context, i, j int) error {
		item, err := b.kbsPrepare(ctx, nil, new(phases))
		if err != nil {
			return err
		}
		workers[i].prepared[j] = item
		return nil
	}); err != nil {
		return err
	}
	total := b.concurrency * b.count
	cookies := make(map[string]struct{}, total)
	nonces := make(map[string]struct{}, total)
	for _, worker := range workers {
		for _, item := range worker.prepared {
			if _, duplicate := cookies[item.cookie.Value]; duplicate {
				return errors.New("prepared KBS corpus contains a duplicate session")
			}
			if _, duplicate := nonces[item.nonce]; duplicate {
				return errors.New("prepared KBS corpus contains a duplicate nonce")
			}
			cookies[item.cookie.Value] = struct{}{}
			nonces[item.nonce] = struct{}{}
		}
	}
	return nil
}

func (b *benchmark) run() error {
	workers := make([]worker, b.concurrency)
	for i := range workers {
		w := worker{b: b, index: i}
		if strings.HasPrefix(b.scenario, "kbs-") && b.scenario != "kbs-auth" && !b.freshKey && !b.preparedKBS() {
			var err error
			w.key, err = newKey(b.keyAlgorithm)
			if err != nil {
				return errors.New("worker key generation failed")
			}
		}
		if b.scenario == "kbs-session" || b.scenario == "kbs-bearer" {
			var err error
			w.session, err = b.kbsAttest(context.Background(), w.key, new(phases))
			if err != nil {
				return fmt.Errorf("prepare worker %d session: %w", i, err)
			}
		}
		workers[i] = w
	}
	var preparation time.Duration
	if b.preparedProof() {
		started := time.Now()
		prepare := b.prepareASCorpus
		if b.preparedKBS() {
			prepare = b.prepareKBSCorpus
		}
		if err := prepare(workers); err != nil {
			return err
		}
		preparation = time.Since(started)
	}
	var when time.Time
	var scheduledWarmEnd time.Time
	if b.startAt != "" {
		var err error
		when, err = time.Parse(time.RFC3339Nano, b.startAt)
		if err != nil {
			return errors.New("--start-at must be an RFC3339 timestamp")
		}
		if time.Until(when) <= 0 {
			return errors.New("scheduled start is too soon for preparation and warmup")
		}
		scheduledWarmEnd = when.Add(-750 * time.Millisecond)
	}
	if b.warmup > 0 {
		// Fail fast on mismatched config or protocol before offering load.
		if _, err := workers[0].operation(context.Background()); err != nil {
			return fmt.Errorf("preflight: %w", err)
		}
		if pending := workers[0].pending; pending != nil {
			if err := b.verifyResource(pending.body, pending.key); err != nil {
				return fmt.Errorf("preflight: %w", err)
			}
		}
		warmEnd := time.Now().Add(b.warmup)
		warmCtx := context.Background()
		if !when.IsZero() {
			warmEnd = scheduledWarmEnd
			delay := time.Until(warmEnd) - b.warmup
			if delay <= 0 {
				return errors.New("scheduled start is too soon for preparation and warmup")
			}
			time.Sleep(delay)
			var cancel context.CancelFunc
			warmCtx, cancel = context.WithDeadline(warmCtx, warmEnd)
			defer cancel()
		}
		var warming sync.WaitGroup
		for i := range workers {
			warming.Go(func() {
				for time.Now().Before(warmEnd) {
					workers[i].operation(warmCtx)
				}
			})
		}
		warming.Wait()
	}
	if !when.IsZero() && time.Since(when) > 250*time.Millisecond {
		return errors.New("scheduled start missed by more than 250ms")
	}
	if delay := time.Until(when); !when.IsZero() && delay > 0 {
		time.Sleep(delay)
	}
	start := time.Now()
	end := start.Add(b.duration)
	if !when.IsZero() {
		end = when.Add(b.duration)
	}
	results := make([][]sample, b.concurrency)
	drained := make([]int, b.concurrency)
	var measuring sync.WaitGroup
	for i := range workers {
		measuring.Go(func() {
			for n := 0; (b.count > 0 && n < b.count) || (b.count == 0 && time.Now().Before(end)); n++ {
				p, err := workers[i].operation(context.Background())
				finish := time.Now()
				if b.count == 0 && finish.After(end) {
					drained[i]++
					break
				}
				results[i] = append(results[i], sample{finish.Sub(start), category(err), p, workers[i].pending})
				if err != nil && n == 0 && b.count == 1 {
					fmt.Fprintln(os.Stderr, err)
				}
			}
		})
	}
	measuring.Wait()
	result := summary{
		Schema: 1, Scenario: b.scenario, Group: b.group, Host: b.host, Concurrency: b.concurrency, Repeat: b.repeat,
		Started: start.UTC(), Elapsed: end.Sub(start).Seconds(), ErrorCounts: map[string]int{}, Phases: map[string]phaseSummary{},
		EventLog: b.ccel != nil, KeepAlive: !b.noReuse, FreshKey: b.freshKey, WarmupS: b.warmup.Seconds(), ClientCPUs: runtime.NumCPU(),
		Measurement: "duration", DeferredJWE: b.deferDecrypt,
	}
	if b.count > 0 {
		result.Measurement = "count"
		result.Elapsed = time.Since(start).Seconds()
	}
	if b.scenario != "as-challenge" && b.scenario != "kbs-auth" {
		result.QuoteMode = b.quoteMode
	}
	if strings.HasPrefix(b.scenario, "kbs-") && b.scenario != "kbs-auth" {
		result.KeyAlgorithm = b.keyAlgorithm
	}
	if b.getsResource() {
		result.PayloadSize = len(b.expected)
	}
	if b.scenario == "as-verify" {
		result.Corpus = b.corpus
	}
	if b.preparedProof() {
		result.Measurement = "fixed-count"
		result.Corpus = b.concurrency * b.count
		result.PrepWorkers = min(b.prepConcurrency, result.Corpus)
		result.PreparationS = preparation.Seconds()
		result.FreshKey = b.preparedKBS()
	}
	var grouped [phaseCount][]time.Duration
	for i, samples := range results {
		result.OutsideWindow += drained[i]
		result.Operations += len(samples)
		for j := range samples {
			sample := &samples[j]
			if pending := sample.pending; pending != nil {
				if err := b.verifyResource(pending.body, pending.key); err != nil {
					sample.err = category(err)
				}
				sample.pending = nil
			}
			if sample.err != "" {
				result.Failed++
				result.ErrorCounts[sample.err]++
				continue
			}
			result.OK++
			for phase, elapsed := range sample.phases {
				if elapsed > 0 {
					grouped[phase] = append(grouped[phase], elapsed)
				}
			}
		}
	}
	result.Throughput = float64(result.OK) / result.Elapsed
	for phase, values := range grouped {
		if len(values) != 0 {
			result.Phases[names[phase]] = stats(values)
		}
	}
	if b.rawPath != "" {
		if err := writeRaw(b.rawPath, results); err != nil {
			return err
		}
	}
	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if b.outPath != "" {
		return os.WriteFile(b.outPath, append(output, '\n'), 0o600)
	}
	_, err = fmt.Fprintln(os.Stdout, string(output))
	return err
}

func execute() error {
	s, err := parseFlags()
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxIdleConns = s.concurrency * 2
	transport.MaxIdleConnsPerHost = s.concurrency
	transport.DisableKeepAlives = s.noReuse
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: s.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	b := benchmark{settings: s, client: client, expected: []byte("0123456789ABCDEF0123456789ABCDEF")}
	if s.expectedFile != "" {
		b.expected, err = os.ReadFile(s.expectedFile)
		if err != nil {
			return errors.New("could not read expected fixture file")
		}
	}
	if !s.noCCEL && s.scenario != "as-challenge" && s.scenario != "kbs-auth" {
		if b.ccel, err = loadCCEL(); err != nil {
			return err
		}
	}
	if s.scenario == "as-verify" {
		for range s.corpus {
			data, err := randomReportData()
			if err != nil {
				return err
			}
			evidence, err := b.quote(data)
			if err != nil {
				return err
			}
			b.pool = append(b.pool, b.asBody(map[string]any{"raw": url64.EncodeToString(data)}, evidence))
		}
	}
	return b.run()
}

func main() {
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
