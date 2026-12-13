package crtsh

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"errors"
	"testing"
	"time"
)

// fakeConn records the statements executed on it
type fakeConn struct {
	execs  *[]string
	closed bool
	err    error
}

func (c *fakeConn) Prepare(string) (sqldriver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                           { c.closed = true; return nil }
func (c *fakeConn) Begin() (sqldriver.Tx, error)           { return nil, errors.New("not supported") }
func (c *fakeConn) ExecContext(_ context.Context, query string, _ []sqldriver.NamedValue) (sqldriver.Result, error) {
	*c.execs = append(*c.execs, query)
	return sqldriver.RowsAffected(0), c.err
}

type fakeConnector struct {
	execs []string
	conns []*fakeConn
	err   error
}

func (c *fakeConnector) Connect(context.Context) (sqldriver.Conn, error) {
	conn := &fakeConn{execs: &c.execs, err: c.err}
	c.conns = append(c.conns, conn)
	return conn, nil
}

func (c *fakeConnector) Driver() sqldriver.Driver { return nil }

func TestEveryConnectionGetsStatementTimeout(t *testing.T) {
	inner := &fakeConnector{}
	connector := &timeoutConnector{Connector: inner, timeout: 10 * time.Second}
	for i := 0; i < 3; i++ {
		if _, err := connector.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(inner.execs) != 3 {
		t.Fatalf("got %d statements for 3 connections, want 3", len(inner.execs))
	}
	for _, stmt := range inner.execs {
		if stmt != "SET statement_timeout TO 10000" {
			t.Errorf("got %q", stmt)
		}
	}
}

func TestStatementTimeoutFailureClosesConnection(t *testing.T) {
	inner := &fakeConnector{err: errors.New("permission denied")}
	connector := &timeoutConnector{Connector: inner, timeout: time.Second}
	if _, err := connector.Connect(context.Background()); err == nil {
		t.Fatal("no error when SET failed")
	}
	if !inner.conns[0].closed {
		t.Error("connection left open")
	}
}

func TestNoTimeoutSetsNothing(t *testing.T) {
	inner := &fakeConnector{}
	db := sql.OpenDB(&timeoutConnector{Connector: inner})
	defer func() { _ = db.Close() }()
	if _, err := (&timeoutConnector{Connector: inner}).Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(inner.execs) != 0 {
		t.Errorf("got statements %v with no timeout", inner.execs)
	}
	if statementTimeoutSQL(0) != "" || statementTimeoutSQL(500*time.Microsecond) != "" {
		t.Error("sub-millisecond timeouts must not set a limit, which 0 would remove")
	}
}
