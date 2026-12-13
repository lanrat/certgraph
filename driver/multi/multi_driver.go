// Package multi exposes a generic driver interface allowing you to merge the results of multiple other drivers
package multi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lanrat/certgraph/driver"
	"github.com/lanrat/certgraph/fingerprint"
	"github.com/lanrat/certgraph/status"
)

// multiDriver combines multiple certificate discovery drivers into a single interface.
// It executes queries against all drivers concurrently and merges the results.
type multiDriver struct {
	drivers []driver.Driver
}

// Driver creates a new multi-driver instance that combines the provided drivers.
// The resulting driver will query all drivers concurrently and merge their results.
func Driver(drivers []driver.Driver) driver.Driver {
	md := new(multiDriver)
	md.drivers = drivers
	return md
}

// GetName returns a descriptive name listing all combined drivers.
// Format: "multi[driver1,driver2,driver3]"
func (d *multiDriver) GetName() string {
	names := make([]string, 0, len(d.drivers))
	for _, driver := range d.drivers {
		names = append(names, driver.GetName())
	}
	return fmt.Sprintf("multi[%s]", strings.Join(names, ","))
}

// QueryTimeout returns the longest query timeout any combined driver asks for,
// so that a slow driver is not cut short by the others' timeout.
func (d *multiDriver) QueryTimeout() time.Duration {
	var longest time.Duration
	for _, child := range d.drivers {
		longest = max(longest, driver.QueryTimeout(child, 0))
	}
	return longest
}

// QueryDomain executes domain queries against all drivers concurrently.
// Returns a merged result containing certificates and status information from
// the drivers that succeeded. A driver that fails is recorded as an Error status
// for the domain, and the other drivers' results are kept. An error is only
// returned when every driver fails.
func (d *multiDriver) QueryDomain(ctx context.Context, domain string) (driver.Result, error) {
	results := make([]driver.Result, len(d.drivers))
	errs := make([]error, len(d.drivers))
	var wg sync.WaitGroup
	for i, child := range d.drivers {
		wg.Add(1)
		go func(i int, child driver.Driver) {
			defer wg.Done()
			results[i], errs[i] = child.QueryDomain(ctx, domain)
		}(i, child)
	}
	wg.Wait()

	// merge in driver order so the output does not depend on which driver answered first
	r := newResult(domain)
	var failures []error
	for i, child := range d.drivers {
		if errs[i] != nil {
			err := fmt.Errorf("%s: %w", child.GetName(), errs[i])
			failures = append(failures, err)
			r.driverStatuses = append(r.driverStatuses, status.NewMap(domain, status.NewMeta(status.ERROR, err.Error())))
			continue
		}
		if results[i] == nil {
			continue
		}
		if err := r.add(results[i]); err != nil {
			err = fmt.Errorf("%s: %w", child.GetName(), err)
			failures = append(failures, err)
			r.driverStatuses = append(r.driverStatuses, status.NewMap(domain, status.NewMeta(status.ERROR, err.Error())))
		}
	}
	if len(r.results) == 0 && len(failures) > 0 {
		return nil, errors.Join(failures...)
	}
	return r, nil
}

// newResult creates a new multiResult instance for collecting merged driver results.
func newResult(host string) *multiResult {
	r := new(multiResult)
	r.host = host
	r.results = make([]driver.Result, 0, 2)
	r.fingerprints = make(driver.FingerprintMap)
	r.sources = make(map[fingerprint.Fingerprint][]int)
	return r
}

// multiResult aggregates results from multiple drivers for a single domain query.
// It is filled in by QueryDomain before it is returned, and only read after that.
type multiResult struct {
	host           string                            // The queried domain
	results        []driver.Result                   // Results from the drivers that succeeded, in driver order
	fingerprints   driver.FingerprintMap             // Merged fingerprints from all drivers
	sources        map[fingerprint.Fingerprint][]int // Indexes in results of the results that reported each fingerprint
	driverStatuses []status.Map                      // Individual driver status reports
}

// add merges a driver result into this multiResult instance.
func (c *multiResult) add(r driver.Result) error {
	fpm, err := r.GetFingerprints()
	if err != nil {
		return err
	}
	index := len(c.results)
	for domain := range fpm {
		for _, fp := range fpm[domain] {
			// dedupe across drivers, but remember every driver that reported it
			sources := c.sources[fp]
			if len(sources) == 0 {
				c.fingerprints.Add(domain, fp)
			}
			if len(sources) == 0 || sources[len(sources)-1] != index {
				c.sources[fp] = append(sources, index)
			}
		}
	}

	// Store individual driver status
	c.driverStatuses = append(c.driverStatuses, r.GetStatus())
	c.results = append(c.results, r)
	return nil
}

// QueryCert retrieves certificate details from the drivers that reported the
// fingerprint, in driver order. A driver that fails, or that knows the
// certificate but none of its names, is skipped in favor of the next one.
func (c *multiResult) QueryCert(ctx context.Context, fp fingerprint.Fingerprint) (*driver.CertResult, error) {
	sources := c.sources[fp]
	if len(sources) == 0 {
		return nil, fmt.Errorf("certificate %s was not found by any driver", fp.HexString())
	}
	var empty *driver.CertResult
	var errs []error
	for _, index := range sources {
		cr, err := c.results[index].QueryCert(ctx, fp)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if cr == nil {
			continue
		}
		if len(cr.Domains) > 0 {
			return cr, nil
		}
		if empty == nil {
			empty = cr
		}
	}
	if empty != nil {
		return empty, nil
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return nil, fmt.Errorf("no driver returned details for certificate %s", fp.HexString())
}

// GetFingerprints returns the merged fingerprint map from all drivers.
func (c *multiResult) GetFingerprints() (driver.FingerprintMap, error) {
	return c.fingerprints, nil
}

// GetStatus returns a comprehensive status map including individual driver statuses.
// Provides detailed reporting for each driver used in the multi-driver query.
func (c *multiResult) GetStatus() status.Map {
	// Create main multi-driver status
	multiStatus := status.NewMap(c.host, status.New(status.MULTI))

	// Add individual driver statuses with prefixed keys for identification
	for i, driverStatus := range c.driverStatuses {
		for domain, stat := range driverStatus {
			// Prefix with driver index to avoid conflicts
			key := fmt.Sprintf("%s_driver_%d", domain, i)
			multiStatus[key] = stat
		}
	}

	return multiStatus
}

// GetRelated returns a deduplicated list of related domains from all drivers.
// Merges related domain lists from all individual driver results.
func (c *multiResult) GetRelated() ([]string, error) {
	relatedMap := make(map[string]bool)
	for _, result := range c.results {
		related, err := result.GetRelated()
		if err != nil {
			return nil, err
		}
		for _, r := range related {
			relatedMap[r] = true
		}
	}
	related := make([]string, 0, len(relatedMap))
	for r := range relatedMap {
		related = append(related, r)
	}
	return related, nil
}
