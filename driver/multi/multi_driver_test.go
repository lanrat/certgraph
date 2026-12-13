package multi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lanrat/certgraph/driver"
	"github.com/lanrat/certgraph/fingerprint"
	"github.com/lanrat/certgraph/status"
)

// fakeDriver returns fixed fingerprints, and fixed details for some of them
type fakeDriver struct {
	name    string
	err     error
	fps     []fingerprint.Fingerprint
	details map[fingerprint.Fingerprint][]string // missing: an empty result, like crtsh
	timeout time.Duration
	queried *[]string // names of drivers asked for details, in order
}

func (d *fakeDriver) GetName() string { return d.name }

func (d *fakeDriver) QueryTimeout() time.Duration { return d.timeout }

func (d *fakeDriver) QueryDomain(_ context.Context, domain string) (driver.Result, error) {
	if d.err != nil {
		return nil, d.err
	}
	fpm := make(driver.FingerprintMap)
	for _, fp := range d.fps {
		fpm.Add(domain, fp)
	}
	return &fakeResult{driver: d, domain: domain, fpm: fpm}, nil
}

type fakeResult struct {
	driver *fakeDriver
	domain string
	fpm    driver.FingerprintMap
}

func (r *fakeResult) GetStatus() status.Map {
	return status.NewMap(r.domain, status.New(status.CT))
}
func (r *fakeResult) GetRelated() ([]string, error)                   { return nil, nil }
func (r *fakeResult) GetFingerprints() (driver.FingerprintMap, error) { return r.fpm, nil }
func (r *fakeResult) QueryCert(_ context.Context, fp fingerprint.Fingerprint) (*driver.CertResult, error) {
	if r.driver.queried != nil {
		*r.driver.queried = append(*r.driver.queried, r.driver.name)
	}
	// like crtsh: an unknown certificate gives an empty result, not an error
	return &driver.CertResult{Fingerprint: fp, Domains: r.driver.details[fp]}, nil
}

func fp(s string) fingerprint.Fingerprint {
	return fingerprint.FromRawCertBytes([]byte(s))
}

func TestQueryCertUsesDriverThatFoundIt(t *testing.T) {
	var queried []string
	shared, onlyB := fp("shared"), fp("only-b")
	a := &fakeDriver{name: "a", fps: []fingerprint.Fingerprint{shared},
		details: map[fingerprint.Fingerprint][]string{shared: {"a.example.com"}}, queried: &queried}
	b := &fakeDriver{name: "b", fps: []fingerprint.Fingerprint{shared, onlyB},
		details: map[fingerprint.Fingerprint][]string{shared: {"b.example.com"}, onlyB: {"only-b.example.com"}}, queried: &queried}

	res, err := Driver([]driver.Driver{a, b}).QueryDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	fpm, _ := res.GetFingerprints()
	if len(fpm["example.com"]) != 2 {
		t.Errorf("got %d fingerprints, want 2 after dedupe", len(fpm["example.com"]))
	}

	// a certificate only b found must not be answered by a's empty result
	cr, err := res.QueryCert(context.Background(), onlyB)
	if err != nil {
		t.Fatal(err)
	}
	if len(cr.Domains) != 1 || cr.Domains[0] != "only-b.example.com" {
		t.Errorf("got domains %v, want b's", cr.Domains)
	}
	if strings.Join(queried, ",") != "b" {
		t.Errorf("asked %v for details, want only b", queried)
	}

	// a shared certificate is answered by the first driver, in driver order
	queried = nil
	cr, err = res.QueryCert(context.Background(), shared)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Domains[0] != "a.example.com" || strings.Join(queried, ",") != "a" {
		t.Errorf("got %v from %v, want a's", cr.Domains, queried)
	}

	if _, err = res.QueryCert(context.Background(), fp("unknown")); err == nil {
		t.Error("no error for a certificate no driver found")
	}
}

func TestQueryCertSkipsEmptyResults(t *testing.T) {
	shared := fp("shared")
	a := &fakeDriver{name: "a", fps: []fingerprint.Fingerprint{shared}} // knows no names
	b := &fakeDriver{name: "b", fps: []fingerprint.Fingerprint{shared},
		details: map[fingerprint.Fingerprint][]string{shared: {"b.example.com"}}}
	res, err := Driver([]driver.Driver{a, b}).QueryDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	cr, err := res.QueryCert(context.Background(), shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(cr.Domains) != 1 || cr.Domains[0] != "b.example.com" {
		t.Errorf("got domains %v, want b's", cr.Domains)
	}
}

func TestPartialFailureKeepsOtherResults(t *testing.T) {
	good := &fakeDriver{name: "good", fps: []fingerprint.Fingerprint{fp("x")}}
	bad := &fakeDriver{name: "bad", err: errors.New("quota used up")}

	res, err := Driver([]driver.Driver{bad, good}).QueryDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("one failing driver failed the query: %v", err)
	}
	fpm, _ := res.GetFingerprints()
	if len(fpm["example.com"]) != 1 {
		t.Errorf("got %d fingerprints, want the good driver's 1", len(fpm["example.com"]))
	}
	foundError := false
	for _, s := range res.GetStatus() {
		if s.Status == status.ERROR && strings.Contains(s.Meta, "bad: quota used up") {
			foundError = true
		}
	}
	if !foundError {
		t.Errorf("failed driver not in status: %v", res.GetStatus())
	}

	_, err = Driver([]driver.Driver{bad, bad}).QueryDomain(context.Background(), "example.com")
	if err == nil {
		t.Error("no error when every driver failed")
	}
}

func TestQueryTimeoutIsLongest(t *testing.T) {
	d := Driver([]driver.Driver{
		&fakeDriver{name: "a", timeout: time.Second},
		&fakeDriver{name: "b", timeout: time.Minute},
	})
	if got := driver.QueryTimeout(d, 10*time.Second); got != time.Minute {
		t.Errorf("QueryTimeout = %s, want 1m", got)
	}
	if got := driver.QueryTimeout(d, time.Hour); got != time.Hour {
		t.Errorf("QueryTimeout = %s, want the default when it is longer", got)
	}
}
