package web

import _ "embed"

// ReportEndpointPlaceholder is replaced by the HTTP handler with the configured report URL.
const ReportEndpointPlaceholder = "__OTV_REPORT_ENDPOINT__"

// STUNServerPlaceholder is replaced by the HTTP handler with the configured STUN server, if any.
// Pages that serve collector.js themselves can set data-stun="host:port" on the script tag instead.
const STUNServerPlaceholder = "__OTV_STUN_SERVER__"

// CollectorJS is the embedded browser fingerprint and multi-storage recovery collector script.
//
//go:embed collector.js
var CollectorJS []byte
