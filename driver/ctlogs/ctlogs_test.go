package ctlogs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanrat/certgraph/fingerprint"
)

const testKey = "test-secret-key"

// fakeCert is a certificate served by fakeAPI
type fakeCert struct {
	id       string
	notAfter time.Time
	names    []string
	precert  []byte // body of the precertificate, nil if not logged
	final    []byte // body of the final certificate, nil if not logged
	archived bool   // whether bodies can be downloaded
}

func (c fakeCert) fp(body []byte) fingerprint.Fingerprint {
	return fingerprint.FromRawCertBytes(body)
}

func hexHash(body []byte) string {
	if body == nil {
		return ""
	}
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

// fakeAPI is an httptest server imitating api.ctlogs.dev
type fakeAPI struct {
	t        *testing.T
	server   *httptest.Server
	key      string // required key, "" to allow anonymous use
	plan     string
	pageSize int
	certs    map[string][]fakeCert // search results by domain
	byID     map[string]fakeCert
	// handler, if set, answers requests before the default handler; it returns
	// false to fall through
	handler func(w http.ResponseWriter, r *http.Request) bool

	mu       sync.Mutex
	requests []string // paths with query, in order
	inFlight int32
	maxSeen  int32
}

func newFakeAPI(t *testing.T, certs map[string][]fakeCert) *fakeAPI {
	api := &fakeAPI{t: t, plan: "free", pageSize: 2, certs: certs, byID: make(map[string]fakeCert)}
	for _, list := range certs {
		for _, c := range list {
			if c.precert == nil && c.final == nil {
				continue // a repeated search row, not a record
			}
			api.byID[c.id] = c
			if c.precert != nil {
				api.byID[hexHash(c.precert)] = c
			}
			if c.final != nil {
				api.byID[hexHash(c.final)] = c
			}
		}
	}
	api.server = httptest.NewServer(http.HandlerFunc(api.serve))
	t.Cleanup(api.server.Close)
	return api
}

func (api *fakeAPI) count(prefix string) int {
	api.mu.Lock()
	defer api.mu.Unlock()
	n := 0
	for _, r := range api.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (api *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	n := atomic.AddInt32(&api.inFlight, 1)
	defer atomic.AddInt32(&api.inFlight, -1)
	for {
		seen := atomic.LoadInt32(&api.maxSeen)
		if n <= seen || atomic.CompareAndSwapInt32(&api.maxSeen, seen, n) {
			break
		}
	}
	time.Sleep(time.Millisecond) // give concurrent requests a chance to overlap

	api.mu.Lock()
	api.requests = append(api.requests, r.URL.RequestURI())
	api.mu.Unlock()

	if strings.Contains(r.URL.RawQuery, "key=") {
		api.t.Errorf("API key sent in the URL: %s", r.URL.RequestURI())
	}
	auth := r.Header.Get("Authorization")
	if api.key != "" && auth != "Bearer "+api.key {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid api key"})
		return
	}
	if api.key == "" && auth != "" {
		api.t.Errorf("unexpected Authorization header %q", auth)
	}
	if api.handler != nil && api.handler(w, r) {
		return
	}

	path := r.URL.Path
	switch {
	case path == "/v1/usage":
		writeJSON(w, http.StatusOK, usage{Plan: api.plan, MonthlyLimit: 10000, Used: 10, Remaining: 9990, ResetsAt: "2027-01-01T00:00:00Z"})
	case strings.HasPrefix(path, "/v1/domain/"), strings.HasPrefix(path, "/v1/subdomains/"):
		domain := path[strings.LastIndex(path, "/")+1:]
		list := api.certs[domain]
		start := 0
		if after := r.URL.Query().Get("after"); after != "" {
			_, _ = fmt.Sscanf(after, "cursor-%d", &start)
		}
		end := min(start+api.pageSize, len(list))
		page := struct {
			Rows       []map[string]any `json:"rows"`
			HasNext    bool             `json:"has_next"`
			NextCursor string           `json:"next_cursor"`
		}{Rows: []map[string]any{}}
		for _, c := range list[start:end] {
			page.Rows = append(page.Rows, map[string]any{"id": c.id, "not_after": c.notAfter.Format(time.RFC3339)})
		}
		if end < len(list) {
			page.HasNext = true
			page.NextCursor = fmt.Sprintf("cursor-%d", end)
		}
		writeJSON(w, http.StatusOK, page)
	case strings.HasPrefix(path, "/v1/cert/"):
		parts := strings.Split(strings.TrimPrefix(path, "/v1/cert/"), "/")
		c, ok := api.byID[parts[0]]
		if !ok {
			writeJSON(w, http.StatusNotFound, errorResponse{Error: "no such certificate"})
			return
		}
		if len(parts) == 2 {
			var body []byte
			switch parts[1] {
			case "precert.der":
				body = c.precert
			case "final.der":
				body = c.final
			}
			if body == nil || !c.archived {
				writeJSON(w, http.StatusNotFound, errorResponse{Error: "certificate body not archived"})
				return
			}
			w.Header().Set("Content-Type", "application/pkix-cert")
			_, _ = w.Write(body)
			return
		}
		cn := ""
		if len(c.names) > 0 {
			cn = c.names[0]
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":                    c.id,
			"subject_cn":            cn,
			"san_dns":               c.names,
			"precert_sha256":        hexHash(c.precert),
			"final_sha256":          hexHash(c.final),
			"precert_body_archived": c.archived && c.precert != nil,
			"final_body_archived":   c.archived && c.final != nil,
		})
	default:
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "unknown method"})
	}
}

// testDriver creates a driver for api, and returns it with its warnings
func testDriver(t *testing.T, api *fakeAPI, opts options) (*ctlogs, *bytes.Buffer, error) {
	t.Helper()
	warnings := new(bytes.Buffer)
	opts.baseURL = api.server.URL
	opts.warnOut = warnings
	if opts.requestTimeout == 0 {
		opts.requestTimeout = 5 * time.Second
	}
	if opts.queryTimeout == 0 {
		opts.queryTimeout = 30 * time.Second
	}
	d, err := newDriver(opts)
	return d, warnings, err
}

func testCerts() map[string][]fakeCert {
	future := time.Now().Add(30 * 24 * time.Hour)
	past := time.Now().Add(-24 * time.Hour)
	return map[string][]fakeCert{
		"example.com": {
			{id: "a1", notAfter: future, names: []string{"Example.com", "www.example.com"}, precert: []byte("a1-pre"), final: []byte("a1-final"), archived: true},
			{id: "b2", notAfter: past, names: []string{"example.com", "old.example.com"}, precert: []byte("b2-pre")},
			{id: "c3", notAfter: future, names: []string{"example.com", "*.example.com"}, precert: []byte("c3-pre")},
			{id: "a1", notAfter: future}, // listed twice, as archive searches do
		},
		"www.example.com": {
			{id: "a1", notAfter: future, names: []string{"Example.com", "www.example.com"}, precert: []byte("a1-pre"), final: []byte("a1-final"), archived: true},
		},
	}
}

func fpSet(t *testing.T, d *ctlogs, domain string) map[fingerprint.Fingerprint]bool {
	t.Helper()
	res, err := d.QueryDomain(context.Background(), domain)
	if err != nil {
		t.Fatalf("QueryDomain(%s): %v", domain, err)
	}
	fpm, _ := res.GetFingerprints()
	set := make(map[fingerprint.Fingerprint]bool)
	for _, fp := range fpm[domain] {
		if set[fp] {
			t.Errorf("fingerprint %s listed twice", fp.HexString())
		}
		set[fp] = true
	}
	return set
}

func TestQueryDomainAnonymous(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	d, warnings, err := testDriver(t, api, options{maxResults: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), "no API key set ($CTLOGS_API_KEY or -ctlogs-key)") {
		t.Errorf("missing anonymous warning, got %q", warnings.String())
	}
	if api.count("/v1/usage") != 0 {
		t.Error("anonymous driver called /v1/usage")
	}

	certs := testCerts()["example.com"]
	got := fpSet(t, d, "example.com")
	want := []fingerprint.Fingerprint{
		certs[0].fp(certs[0].precert), certs[0].fp(certs[0].final), // both forms of a1
		certs[2].fp(certs[2].precert), // c3; b2 has expired
	}
	if len(got) != len(want) {
		t.Errorf("got %d fingerprints, want %d", len(got), len(want))
	}
	for _, fp := range want {
		if !got[fp] {
			t.Errorf("missing fingerprint %s", fp.HexString())
		}
	}
	if n := api.count("/v1/cert/b2"); n != 0 {
		t.Errorf("expired certificate looked up %d times", n)
	}
	if n := api.count("/v1/domain/example.com"); n != 2 {
		t.Errorf("got %d search pages, want 2", n)
	}

	// the record is cached: another domain with the same certificate costs only its search
	_ = fpSet(t, d, "www.example.com")
	if n := api.count("/v1/cert/a1"); n != 1 {
		t.Errorf("certificate a1 fetched %d times, want 1", n)
	}

	cr, err := d.QueryCert(context.Background(), certs[0].fp(certs[0].final))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cr.Domains, ",") != "example.com,www.example.com" {
		t.Errorf("got domains %v", cr.Domains)
	}
	if api.count("/v1/cert/") != 2 {
		t.Errorf("QueryCert made a request for a cached certificate")
	}
}

func TestIncludeExpiredAndMaxResults(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	d, _, err := testDriver(t, api, options{maxResults: 2, includeExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	got := fpSet(t, d, "example.com")
	// a1 (two forms) and b2, then the limit of 2 certificates is reached
	if len(got) != 3 {
		t.Errorf("got %d fingerprints, want 3", len(got))
	}
	if api.count("/v1/cert/c3") != 0 {
		t.Error("looked up a certificate past maxResults")
	}
}

func TestOneRequestAtATime(t *testing.T) {
	certs := map[string][]fakeCert{}
	future := time.Now().Add(time.Hour)
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("id%d", i)
		certs["example.com"] = append(certs["example.com"], fakeCert{id: id, notAfter: future, names: []string{"example.com"}, precert: []byte(id)})
	}
	api := newFakeAPI(t, certs)
	api.pageSize = 100
	d, _, err := testDriver(t, api, options{maxResults: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = d.QueryDomain(context.Background(), "example.com")
		}()
	}
	wg.Wait()
	if m := atomic.LoadInt32(&api.maxSeen); m != 1 {
		t.Errorf("anonymous driver made %d requests at once, want 1", m)
	}
}

func TestAPIKeyPlans(t *testing.T) {
	for _, tc := range []struct {
		plan        string
		wantArchive bool
		wantSerial  bool
		wantWarning bool
	}{
		{plan: "free", wantSerial: true, wantWarning: true},
		{plan: "standard", wantWarning: true},
		{plan: "prolite", wantWarning: true},
		{plan: "pro", wantArchive: true},
	} {
		t.Run(tc.plan, func(t *testing.T) {
			api := newFakeAPI(t, testCerts())
			api.key = testKey
			api.plan = tc.plan
			d, warnings, err := testDriver(t, api, options{key: testKey, maxResults: 1000, includeExpired: true})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(warnings.String(), "no API key") {
				t.Error("anonymous warning with a key set")
			}
			if got := strings.Contains(warnings.String(), "Pro plan"); got != tc.wantWarning {
				t.Errorf("-ct-expired warning printed: %v, want %v (%q)", got, tc.wantWarning, warnings.String())
			}
			if d.archive != tc.wantArchive {
				t.Errorf("archive = %v, want %v", d.archive, tc.wantArchive)
			}
			if (d.sem != nil) != tc.wantSerial {
				t.Errorf("one request at a time = %v, want %v", d.sem != nil, tc.wantSerial)
			}
			_ = fpSet(t, d, "example.com")
			if got := api.count("/v1/domain/example.com?archive=full"); (got > 0) != tc.wantArchive {
				t.Errorf("got %d archive searches, want archive %v", got, tc.wantArchive)
			}
		})
	}
}

func TestInvalidAPIKey(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	api.key = "the-real-key"
	_, _, err := testDriver(t, api, options{key: testKey})
	if err == nil {
		t.Fatal("no error for an invalid key")
	}
	if statusCode(err) != http.StatusUnauthorized {
		t.Errorf("got %v, want a 401", err)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Errorf("error shows the API key: %v", err)
	}
}

func TestLowCreditsWarning(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	api.key = testKey
	api.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/usage" {
			return false
		}
		writeJSON(w, http.StatusOK, usage{Plan: "free", MonthlyLimit: 10000, Used: 9500, Remaining: 500, ResetsAt: "2027-01-01T00:00:00Z"})
		return true
	}
	_, warnings, err := testDriver(t, api, options{key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), "500 of 10000 monthly credits remain") {
		t.Errorf("missing low credits warning, got %q", warnings.String())
	}
}

func TestSubdomainsTooLargeFallsBack(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	api.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v1/subdomains/") {
			writeJSON(w, http.StatusUnprocessableEntity, errorResponse{Error: "zone too large"})
			return true
		}
		return false
	}
	d, warnings, err := testDriver(t, api, options{maxResults: 1000, includeSubdomains: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := fpSet(t, d, "example.com"); len(got) != 3 {
		t.Errorf("got %d fingerprints from the fallback search, want 3", len(got))
	}
	if !strings.Contains(warnings.String(), "example.com has too many names for a sub-domain search") {
		t.Errorf("missing fallback warning, got %q", warnings.String())
	}
}

func TestQuotaWarnsAndSkips(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	var limited atomic.Bool
	limited.Store(true)
	api.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if !limited.Load() {
			return false
		}
		w.Header().Set("Retry-After", "3600")
		writeJSON(w, http.StatusTooManyRequests, errorResponse{Error: "daily limit reached"})
		return true
	}
	d, warnings, err := testDriver(t, api, options{maxResults: 1000})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	d.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		_, err = d.QueryDomain(context.Background(), "example.com")
		if !errors.Is(err, errQuota) {
			t.Fatalf("query %d: got %v, want errQuota", i, err)
		}
	}
	if n := api.count("/v1/"); n != 1 {
		t.Errorf("made %d requests while the quota was used up, want 1", n)
	}
	if n := strings.Count(warnings.String(), "skipping ctlogs.dev queries for 1h0m0s"); n != 1 {
		t.Errorf("got %d quota warnings, want 1: %q", n, warnings.String())
	}

	// once Retry-After has passed, queries are made again
	limited.Store(false)
	now = now.Add(time.Hour + time.Second)
	if got := fpSet(t, d, "example.com"); len(got) != 3 {
		t.Errorf("got %d fingerprints after the quota reset, want 3", len(got))
	}
}

func TestRetriesBusyResponses(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	var failures atomic.Int32
	api.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v1/domain/") && failures.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "busy"})
			return true
		}
		return false
	}
	d, _, err := testDriver(t, api, options{maxResults: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if got := fpSet(t, d, "example.com"); len(got) != 3 {
		t.Errorf("got %d fingerprints, want 3", len(got))
	}
}

func TestSave(t *testing.T) {
	future := time.Now().Add(time.Hour)
	certs := map[string][]fakeCert{
		"example.com": {
			{id: "a1", notAfter: future, names: []string{"example.com"}, precert: []byte("a1-pre"), final: []byte("a1-final"), archived: true},
			{id: "n2", notAfter: future, names: []string{"example.com"}, precert: []byte("n2-pre")}, // not archived
		},
	}
	api := newFakeAPI(t, certs)
	dir := t.TempDir()
	d, warnings, err := testDriver(t, api, options{maxResults: 1000, savePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	_ = fpSet(t, d, "example.com")

	for _, body := range [][]byte{[]byte("a1-pre"), []byte("a1-final")} {
		fp := fingerprint.FromRawCertBytes(body)
		if _, err := os.Stat(filepath.Join(dir, fp.HexString()+".pem")); err != nil {
			t.Errorf("certificate %s not saved: %v", fp.HexString(), err)
		}
	}
	if n := api.count("/v1/cert/n2/"); n != 0 {
		t.Errorf("downloaded a certificate the API does not have %d times", n)
	}
	if warnings.Len() > 0 && strings.Contains(warnings.String(), "saving") {
		t.Errorf("unexpected warnings: %q", warnings.String())
	}
}

func TestSaveRejectsWrongBody(t *testing.T) {
	future := time.Now().Add(time.Hour)
	certs := map[string][]fakeCert{
		"example.com": {{id: "a1", notAfter: future, names: []string{"example.com"}, final: []byte("a1-final"), archived: true}},
	}
	api := newFakeAPI(t, certs)
	api.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, ".der") {
			_, _ = w.Write([]byte("something else"))
			return true
		}
		return false
	}
	dir := t.TempDir()
	d, warnings, err := testDriver(t, api, options{maxResults: 1000, savePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	_ = fpSet(t, d, "example.com")
	files, _ := os.ReadDir(dir)
	if len(files) != 0 {
		t.Errorf("saved %d files with the wrong hash", len(files))
	}
	if !strings.Contains(warnings.String(), "not saving final certificate a1") {
		t.Errorf("missing warning, got %q", warnings.String())
	}
}

func TestQueryCertByFingerprint(t *testing.T) {
	api := newFakeAPI(t, testCerts())
	d, _, err := testDriver(t, api, options{maxResults: 1000})
	if err != nil {
		t.Fatal(err)
	}
	fp := fingerprint.FromRawCertBytes([]byte("c3-pre"))
	cr, err := d.QueryCert(context.Background(), fp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cr.Domains, ",") != "*.example.com,example.com" {
		t.Errorf("got domains %v", cr.Domains)
	}
	if n := api.count("/v1/cert/" + hexHash([]byte("c3-pre"))); n != 1 {
		t.Errorf("got %d lookups by fingerprint, want 1", n)
	}

	_, err = d.QueryCert(context.Background(), fingerprint.FromRawCertBytes([]byte("unknown")))
	if statusCode(err) != http.StatusNotFound {
		t.Errorf("got %v for an unknown fingerprint, want a 404", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 0},
		{"120", 2 * time.Minute},
		{"-5", 0},
		{"Sun, 13 Dec 2026 00:01:00 GMT", time.Minute},
		{"nonsense", 0},
	} {
		if got := parseRetryAfter(tc.value, now); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %s, want %s", tc.value, got, tc.want)
		}
	}
}
