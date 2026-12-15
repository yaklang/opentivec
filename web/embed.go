// Package web is a compatibility shim for the browser collector asset.
//
// Deprecated: import github.com/yaklang/opentivec/collect/web instead.
package web

import collectweb "github.com/yaklang/opentivec/collect/web"

// ReportEndpointPlaceholder is replaced by the HTTP handler with the configured report URL.
//
// Deprecated: use collect/web.ReportEndpointPlaceholder.
const ReportEndpointPlaceholder = collectweb.ReportEndpointPlaceholder

// CollectorJS is the embedded browser fingerprint and multi-storage recovery collector script.
//
// Deprecated: use collect/web.CollectorJS.
var CollectorJS = collectweb.CollectorJS
