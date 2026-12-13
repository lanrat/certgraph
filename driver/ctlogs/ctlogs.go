// Package ctlogs implements a certgraph driver for the ctlogs.dev Certificate
// Transparency search API.
//
// https://ctlogs.dev/ API documentation: https://api.ctlogs.dev/
//
// The API can be used without a key, within a small daily allowance. A key, free
// for non-commercial use, is set with $CTLOGS_API_KEY or -ctlogs-key.
//
// Search results do not include certificate fingerprints or names, so every new
// certificate found costs one more request to fetch its record. Records are
// cached for the whole run, so a certificate shared by many domains is only
// fetched once.
package ctlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lanrat/certgraph/driver"
	"github.com/lanrat/certgraph/fingerprint"
	"github.com/lanrat/certgraph/status"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const (
	driverName     = "ctlogs"
	defaultBaseURL = "https://api.ctlogs.dev"
	userAgent      = "certgraph (+https://github.com/lanrat/certgraph)"

	// maxAttempts is how many times a request is made while the API answers
	// that it is busy or rate limited
	maxAttempts = 3
	// maxRetryWait is the longest certgraph waits to retry a request. A longer
	// Retry-After means a quota is used up: ctlogs.dev queries are then skipped
	// until it has passed.
	maxRetryWait = 30 * time.Second
	// maxAnonymousPages is how many pages of a search the API serves without a key
	maxAnonymousPages = 10
	// lookupParallelism is how many certificate records one domain fetches at
	// once. Plans limited to one request at a time still fetch them one by one.
	lookupParallelism = 8
	// maxBodySize limits how much of a response is read
	maxBodySize = 32 << 20
	// startupTimeout limits the API key check when -timeout is 0
	startupTimeout = 30 * time.Second

	expiredWarning = "-ct-expired only finds certificates that expired in the last 90 days: older certificates need a ctlogs.dev Pro plan"
)

var (
	apiKey              = driver.NewSecret("ctlogs-key", "CTLOGS_API_KEY", "ctlogs.dev API key")
	queryTimeoutSeconds = flag.Uint("ctlogs-timeout", 120, "seconds allowed for each domain's ctlogs.dev searches and certificate lookups")
)

// errQuota is returned, wrapped, while a ctlogs.dev request quota is used up
var errQuota = errors.New("ctlogs.dev request quota used up")

func init() {
	driver.AddDriver(driverName)
}

// options configures a ctlogs driver
type options struct {
	baseURL           string        // API base URL, without a trailing slash
	key               string        // API key, "" for anonymous use
	maxResults        int           // most certificates to return for a domain, 0 for no limit
	requestTimeout    time.Duration // limit for each HTTP request, 0 for none
	queryTimeout      time.Duration // time allowed for one domain's queries
	savePath          string        // folder to save certificates to, "" to not save
	includeSubdomains bool
	includeExpired    bool
	warnOut           io.Writer // where warnings are written
}

// ctlogs is a driver for the ctlogs.dev API
type ctlogs struct {
	opts    options
	client  *http.Client
	archive bool          // search the full archive: Pro plan with -ct-expired
	sem     chan struct{} // limits requests in flight; nil when the plan allows parallel requests
	now     func() time.Time
	lookups singleflight.Group

	mu           sync.Mutex
	certsByID    map[string][]fingerprint.Fingerprint           // fingerprints of each certificate record fetched
	certsByFP    map[fingerprint.Fingerprint]*driver.CertResult // details of each fingerprint
	blockedUntil time.Time                                      // no requests are made before this time

	warnMu sync.Mutex
}

// ctlogsResult holds the certificates found for one domain
type ctlogsResult struct {
	host         string
	fingerprints driver.FingerprintMap
	driver       *ctlogs
}

// GetFingerprints returns the fingerprints of the certificates found for the domain
func (r *ctlogsResult) GetFingerprints() (driver.FingerprintMap, error) {
	return r.fingerprints, nil
}

// GetStatus returns the status of the domain
func (r *ctlogsResult) GetStatus() status.Map {
	return status.NewMap(r.host, status.New(status.CT))
}

// GetRelated returns nothing: CT searches do not find related domains
func (r *ctlogsResult) GetRelated() ([]string, error) {
	return nil, nil
}

// QueryCert returns the names in a certificate
func (r *ctlogsResult) QueryCert(ctx context.Context, fp fingerprint.Fingerprint) (*driver.CertResult, error) {
	return r.driver.QueryCert(ctx, fp)
}

// Driver creates a driver for the ctlogs.dev API. When an API key is set it is
// checked, and the key's plan sets how many requests are made at once. Warnings
// about the limits that apply are printed to stderr.
func Driver(maxQueryResults int, timeout time.Duration, savePath string, includeSubdomains, includeExpired bool) (driver.Driver, error) {
	return newDriver(options{
		baseURL:           defaultBaseURL,
		key:               apiKey.Value(),
		maxResults:        maxQueryResults,
		requestTimeout:    timeout,
		queryTimeout:      time.Duration(*queryTimeoutSeconds) * time.Second,
		savePath:          savePath,
		includeSubdomains: includeSubdomains,
		includeExpired:    includeExpired,
		warnOut:           os.Stderr,
	})
}

// newDriver creates a driver with opts
func newDriver(opts options) (*ctlogs, error) {
	if opts.warnOut == nil {
		opts.warnOut = io.Discard
	}
	d := &ctlogs{
		opts:      opts,
		client:    &http.Client{Timeout: opts.requestTimeout},
		now:       time.Now,
		certsByID: make(map[string][]fingerprint.Fingerprint),
		certsByFP: make(map[fingerprint.Fingerprint]*driver.CertResult),
	}

	if opts.key == "" {
		// anonymous use allows one request at a time
		d.sem = make(chan struct{}, 1)
		d.warnf("no API key set ($%s or -%s): anonymous use is limited to 200 requests a day, and every new certificate found costs a request",
			apiKey.EnvName(), apiKey.FlagName())
		if opts.includeExpired {
			d.warnf(expiredWarning)
		}
		return d, nil
	}

	timeout := opts.requestTimeout
	if timeout <= 0 {
		timeout = startupTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	u, err := d.usage(ctx)
	if err != nil {
		return nil, fmt.Errorf("ctlogs: checking API key: %w", err)
	}

	switch u.Plan {
	case "standard", "prolite", "pro":
		// paid plans allow parallel requests
	default:
		// free keys allow one request at a time
		d.sem = make(chan struct{}, 1)
	}

	if u.Remaining <= 0 {
		d.warnf("the monthly quota of %d credits is used up until %s: ctlogs.dev queries will be skipped", u.MonthlyLimit, u.ResetsAt)
	} else if u.MonthlyLimit > 0 && u.Remaining < u.MonthlyLimit/10 {
		d.warnf("%d of %d monthly credits remain, and every new certificate found costs a credit", u.Remaining, u.MonthlyLimit)
	}

	if opts.includeExpired {
		if u.Plan == "pro" {
			d.archive = true
		} else {
			d.warnf(expiredWarning)
		}
	}
	return d, nil
}

// GetName returns the name of the driver
func (d *ctlogs) GetName() string {
	return driverName
}

// QueryTimeout returns the time allowed for one domain's queries, which can
// take many requests made one at a time
func (d *ctlogs) QueryTimeout() time.Duration {
	return d.opts.queryTimeout
}

// QueryDomain searches for the certificates of domain, and fetches the record
// of each one not seen before in this run
func (d *ctlogs) QueryDomain(ctx context.Context, domain string) (driver.Result, error) {
	result := &ctlogsResult{
		host:         domain,
		fingerprints: make(driver.FingerprintMap),
		driver:       d,
	}
	ids, err := d.search(ctx, domain)
	if err != nil {
		return result, err
	}
	fps, err := d.lookupAll(ctx, ids)
	if err != nil {
		return result, err
	}
	for _, fp := range fps {
		result.fingerprints.Add(domain, fp)
	}
	return result, nil
}

// QueryCert returns the names in the certificate with fingerprint fp
func (d *ctlogs) QueryCert(ctx context.Context, fp fingerprint.Fingerprint) (*driver.CertResult, error) {
	if cr := d.cached(fp); cr != nil {
		return cr, nil
	}
	// not found by a search in this run: the API also finds records by fingerprint
	if _, err := d.lookup(ctx, hex.EncodeToString(fp[:])); err != nil {
		return nil, err
	}
	if cr := d.cached(fp); cr != nil {
		return cr, nil
	}
	return nil, fmt.Errorf("ctlogs: certificate %s not found", fp.HexString())
}

// cached returns a copy of the details of fp, or nil if they have not been fetched
func (d *ctlogs) cached(fp fingerprint.Fingerprint) *driver.CertResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	cr, ok := d.certsByFP[fp]
	if !ok {
		return nil
	}
	return &driver.CertResult{Fingerprint: cr.Fingerprint, Domains: slices.Clone(cr.Domains)}
}

// search returns the ids of the certificates for domain, and for the names under
// it with -ct-subdomains
func (d *ctlogs) search(ctx context.Context, domain string) ([]string, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if d.opts.includeSubdomains {
		ids, err := d.searchMethod(ctx, "subdomains", domain)
		if statusCode(err) != http.StatusUnprocessableEntity {
			return ids, err
		}
		// zones with too many names, such as amazonaws.com, cannot be listed
		d.warnf("%s has too many names for a sub-domain search: searching for the exact name only", domain)
	}
	return d.searchMethod(ctx, "domain", domain)
}

// searchMethod pages through the results of a search method for domain and
// returns the ids of the certificates found, up to maxResults
func (d *ctlogs) searchMethod(ctx context.Context, method, domain string) ([]string, error) {
	query := url.Values{}
	if d.archive {
		query.Set("archive", "full")
	}
	path := "/v1/" + method + "/" + url.PathEscape(domain)
	now := d.now()
	seen := make(map[string]bool)
	var ids []string
	for page := 1; ; page++ {
		var list certList
		if err := d.getJSON(ctx, path, query, &list); err != nil {
			return nil, err
		}
		for _, row := range list.Rows {
			// archive searches list a certificate once for each of its names
			if row.ID == "" || seen[row.ID] {
				continue
			}
			seen[row.ID] = true
			if !d.opts.includeExpired && expired(row, now) {
				continue
			}
			ids = append(ids, row.ID)
			if d.opts.maxResults > 0 && len(ids) >= d.opts.maxResults {
				return ids, nil
			}
		}
		if !list.HasNext || list.NextCursor == "" || list.NextCursor == query.Get("after") {
			return ids, nil
		}
		if d.opts.key == "" && page >= maxAnonymousPages {
			return ids, nil
		}
		query.Set("after", list.NextCursor)
	}
}

// expired reports whether row's certificate expired before now
func expired(row certRow, now time.Time) bool {
	notAfter, err := time.Parse(time.RFC3339, row.NotAfter)
	return err == nil && notAfter.Before(now)
}

// lookupAll returns the fingerprints of the certificates with ids, fetching the
// records not seen before. Certificates the API no longer finds are skipped.
func (d *ctlogs) lookupAll(ctx context.Context, ids []string) ([]fingerprint.Fingerprint, error) {
	found := make([][]fingerprint.Fingerprint, len(ids))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(lookupParallelism)
	for i, id := range ids {
		g.Go(func() error {
			fps, err := d.lookup(gctx, id)
			if statusCode(err) == http.StatusNotFound {
				return nil
			}
			found[i] = fps
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	seen := make(map[fingerprint.Fingerprint]bool)
	var fps []fingerprint.Fingerprint
	for _, certFPs := range found {
		for _, fp := range certFPs {
			if !seen[fp] {
				seen[fp] = true
				fps = append(fps, fp)
			}
		}
	}
	return fps, nil
}

// lookup returns the fingerprints of the certificate with id, which is a search
// result id or a SHA-256 fingerprint in hex. Its record is fetched on first use.
func (d *ctlogs) lookup(ctx context.Context, id string) ([]fingerprint.Fingerprint, error) {
	d.mu.Lock()
	fps, ok := d.certsByID[id]
	d.mu.Unlock()
	if ok {
		return fps, nil
	}
	// several domains can find the same certificate at once: fetch it once
	v, err, _ := d.lookups.Do(id, func() (any, error) {
		return d.fetchCert(ctx, id)
	})
	if err != nil {
		return nil, err
	}
	return v.([]fingerprint.Fingerprint), nil
}

// certBody is one of the two forms of a certificate in a record
type certBody struct {
	fp       fingerprint.Fingerprint
	kind     string // precert or final
	archived bool   // whether the API can serve the certificate itself
}

// fetchCert fetches the record of certificate id, caches its details and saves
// it with -save. It returns the fingerprints of the record's precertificate and
// final certificate, whichever were logged: crt.sh lists them as two
// certificates, and the final certificate is the one servers present.
func (d *ctlogs) fetchCert(ctx context.Context, id string) ([]fingerprint.Fingerprint, error) {
	var detail certDetail
	if err := d.getJSON(ctx, "/v1/cert/"+url.PathEscape(id), nil, &detail); err != nil {
		return nil, err
	}
	if detail.ID == "" {
		detail.ID = id
	}
	bodies, err := certBodies(detail)
	if err != nil {
		return nil, err
	}
	domains := certDomains(detail)

	fps := make([]fingerprint.Fingerprint, 0, len(bodies))
	d.mu.Lock()
	for _, b := range bodies {
		fps = append(fps, b.fp)
		d.certsByFP[b.fp] = &driver.CertResult{Fingerprint: b.fp, Domains: domains}
	}
	d.certsByID[id] = fps
	d.certsByID[detail.ID] = fps
	d.mu.Unlock()

	if d.opts.savePath != "" {
		d.save(ctx, detail.ID, bodies)
	}
	return fps, nil
}

// certBodies returns the forms of the certificate in detail that were logged
func certBodies(detail certDetail) ([]certBody, error) {
	forms := []struct {
		kind     string
		hash     string
		archived bool
	}{
		{"precert", detail.PrecertSHA256, detail.PrecertBodyArchived},
		{"final", detail.FinalSHA256, detail.FinalBodyArchived},
	}
	var bodies []certBody
	for _, form := range forms {
		if form.hash == "" {
			continue
		}
		fp, err := parseSHA256(form.hash)
		if err != nil {
			return nil, fmt.Errorf("ctlogs: certificate %s: bad %s_sha256: %w", detail.ID, form.kind, err)
		}
		if len(bodies) > 0 && bodies[0].fp == fp {
			continue
		}
		bodies = append(bodies, certBody{fp: fp, kind: form.kind, archived: form.archived})
	}
	if len(bodies) == 0 {
		return nil, fmt.Errorf("ctlogs: certificate %s has no fingerprint", detail.ID)
	}
	return bodies, nil
}

// parseSHA256 parses a SHA-256 hash in hex
func parseSHA256(hash string) (fingerprint.Fingerprint, error) {
	b, err := hex.DecodeString(hash)
	if err != nil {
		return fingerprint.Fingerprint{}, err
	}
	if len(b) != sha256.Size {
		return fingerprint.Fingerprint{}, fmt.Errorf("got %d bytes, want %d", len(b), sha256.Size)
	}
	return fingerprint.FromHashBytes(b), nil
}

// certDomains returns the sorted, lower case, unique names in a certificate:
// its common name and DNS subject alternative names, as driver.NewCertResult does
func certDomains(detail certDetail) []string {
	seen := make(map[string]bool)
	domains := make([]string, 0, len(detail.SANDNS)+1)
	for _, name := range append([]string{detail.SubjectCN}, detail.SANDNS...) {
		name = strings.ToLower(name)
		if name != "" && !seen[name] {
			seen[name] = true
			domains = append(domains, name)
		}
	}
	sort.Strings(domains)
	return domains
}

// save writes the certificates in a record to the -save folder, skipping those
// already saved and those the API does not have. Failures are warnings, so they
// do not stop the crawl.
func (d *ctlogs) save(ctx context.Context, id string, bodies []certBody) {
	for _, b := range bodies {
		file := filepath.Join(d.opts.savePath, b.fp.HexString()+".pem")
		if _, err := os.Stat(file); err == nil {
			continue
		}
		if !b.archived {
			continue
		}
		der, err := d.get(ctx, "/v1/cert/"+url.PathEscape(id)+"/"+b.kind+".der", nil)
		if err != nil {
			if statusCode(err) != http.StatusNotFound {
				d.warnf("saving %s certificate %s: %v", b.kind, id, err)
			}
			continue
		}
		if fingerprint.FromRawCertBytes(der) != b.fp {
			d.warnf("not saving %s certificate %s: its SHA-256 is not %s", b.kind, id, b.fp.HexString())
			continue
		}
		if err := driver.RawCertToPEMFile(der, file); err != nil {
			d.warnf("saving %s certificate %s: %v", b.kind, id, err)
		}
	}
}

// usage returns the plan and quota of the API key
func (d *ctlogs) usage(ctx context.Context) (*usage, error) {
	var u usage
	if err := d.getJSON(ctx, "/v1/usage", nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// apiError is an error response from the API
type apiError struct {
	StatusCode int
	Message    string
	RetryAfter time.Duration
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("ctlogs.dev: %d %s", e.StatusCode, http.StatusText(e.StatusCode))
	}
	return fmt.Sprintf("ctlogs.dev: %d %s: %s", e.StatusCode, http.StatusText(e.StatusCode), e.Message)
}

// statusCode returns the HTTP status of an API error, or 0 for other errors
func statusCode(err error) int {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// retryable reports whether a request that got status may work if made again
func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// getJSON requests path from the API and decodes the JSON response into v
func (d *ctlogs) getJSON(ctx context.Context, path string, query url.Values, v any) error {
	body, err := d.get(ctx, path, query)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("ctlogs.dev: decoding %s: %w", path, err)
	}
	return nil
}

// get requests path from the API and returns the response body. Requests the API
// answers are busy or rate limited are retried when Retry-After is short. When
// a rate limit is reached for longer, a warning is printed and requests fail
// with errQuota until it has passed.
func (d *ctlogs) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		if err := d.checkBlocked(); err != nil {
			return nil, err
		}
		body, err := d.do(ctx, path, query)
		var apiErr *apiError
		if err == nil || !errors.As(err, &apiErr) || !retryable(apiErr.StatusCode) {
			return body, err
		}
		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = time.Duration(attempt) * time.Second
		}
		if attempt >= maxAttempts || wait > maxRetryWait || !fitsDeadline(ctx, wait) {
			if apiErr.StatusCode == http.StatusTooManyRequests {
				d.block(wait, apiErr)
				return nil, fmt.Errorf("%w: %w", errQuota, err)
			}
			return nil, err
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// do makes one request to the API
func (d *ctlogs) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := d.opts.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if d.opts.key != "" {
		// a header, not the ?key= parameter, so the key stays out of URLs and logs
		req.Header.Set("Authorization", "Bearer "+d.opts.key)
	}

	if err := d.acquire(ctx); err != nil {
		return nil, err
	}
	defer d.release()

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return body, nil
	}
	apiErr := &apiError{
		StatusCode: resp.StatusCode,
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), d.now()),
	}
	var errResp errorResponse
	if json.Unmarshal(body, &errResp) == nil {
		apiErr.Message = errResp.Error
	}
	return nil, apiErr
}

// acquire waits for a turn to make a request, on plans that allow one at a time
func (d *ctlogs) acquire(ctx context.Context) error {
	if d.sem == nil {
		return nil
	}
	select {
	case d.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// release ends a turn taken with acquire
func (d *ctlogs) release() {
	if d.sem != nil {
		<-d.sem
	}
}

// block stops requests for wait after a rate limit is reached, and prints a
// warning unless requests were already stopped
func (d *ctlogs) block(wait time.Duration, cause error) {
	now := d.now()
	until := now.Add(wait)
	d.mu.Lock()
	alreadyBlocked := d.blockedUntil.After(now)
	if until.After(d.blockedUntil) {
		d.blockedUntil = until
	}
	d.mu.Unlock()
	if !alreadyBlocked {
		d.warnf("%v: skipping ctlogs.dev queries for %s", cause, wait.Round(time.Second))
	}
}

// checkBlocked returns an error wrapping errQuota while requests are stopped
func (d *ctlogs) checkBlocked() error {
	d.mu.Lock()
	until := d.blockedUntil
	d.mu.Unlock()
	if d.now().Before(until) {
		return fmt.Errorf("%w until %s", errQuota, until.Format(time.RFC3339))
	}
	return nil
}

// warnf prints a warning
func (d *ctlogs) warnf(format string, a ...any) {
	d.warnMu.Lock()
	defer d.warnMu.Unlock()
	_, _ = fmt.Fprintf(d.opts.warnOut, "ctlogs: warning: %s\n", fmt.Sprintf(format, a...))
}

// parseRetryAfter parses a Retry-After header, in seconds or as a date
func parseRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		return max(time.Duration(seconds)*time.Second, 0)
	}
	if t, err := http.ParseTime(value); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

// fitsDeadline reports whether ctx allows waiting for wait
func fitsDeadline(ctx context.Context, wait time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) > wait
}

// sleep waits for wait, or until ctx is done
func sleep(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
