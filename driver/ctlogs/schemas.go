package ctlogs

// API response types, from https://api.ctlogs.dev/openapi.json
// Only the fields certgraph uses are decoded.

// certList is a page of certificate search results from /v1/domain and /v1/subdomains
type certList struct {
	Rows       []certRow `json:"rows"`
	HasNext    bool      `json:"has_next"`
	NextCursor string    `json:"next_cursor"`
}

// certRow is one certificate in a search result. It holds no fingerprint and
// not the certificate's names: those come from /v1/cert/{id}.
type certRow struct {
	ID       string `json:"id"`
	NotAfter string `json:"not_after"` // RFC 3339
}

// certDetail is the full record of a certificate from /v1/cert/{id}.
// One record covers both the precertificate and the final certificate.
type certDetail struct {
	ID                  string   `json:"id"`
	SubjectCN           string   `json:"subject_cn"`
	SANDNS              []string `json:"san_dns"`
	PrecertSHA256       string   `json:"precert_sha256"` // "" when not logged
	FinalSHA256         string   `json:"final_sha256"`   // "" when not logged
	PrecertBodyArchived bool     `json:"precert_body_archived"`
	FinalBodyArchived   bool     `json:"final_body_archived"`
}

// usage is the plan and quota of an API key, from /v1/usage
type usage struct {
	Plan         string `json:"plan"` // free, standard, prolite or pro
	MonthlyLimit int    `json:"monthly_limit"`
	Used         int    `json:"used"`
	Remaining    int    `json:"remaining"`
	ResetsAt     string `json:"resets_at"` // RFC 3339
}

// errorResponse is the body of every error response
type errorResponse struct {
	Error string `json:"error"`
}
