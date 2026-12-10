package web

import _ "embed"

// ReportEndpointPlaceholder is replaced by the HTTP handler with the configured report URL.
const ReportEndpointPlaceholder = "__OTV_REPORT_ENDPOINT__"

// CollectorJS is the embedded browser fingerprint and multi-storage recovery collector script.
//
//go:embed collector.js
var CollectorJS []byte
