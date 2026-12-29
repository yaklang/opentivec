// Package link finds visits that share habits or belongings, so that an operator
// can connect the same person or crew after they changed machine, browser and IP.
//
// It works offline on request logs and covers command-line clients as well as
// browsers, because it looks at what was asked for rather than at the client:
// odd parameter names and orders, hand-written payloads, callback hosts, private
// wordlists, unusual headers, markers this site issued, and scans that were
// blocked and continued from another address.
//
// Results are facts with counts, not probabilities. A Pair never claims that two
// sources are one person: a crew, a class using one tutorial, or somebody copying
// another visitor's requests can share every trait this package reads. Do not ban
// or merge identities on a Pair alone.
//
// Evidence quotes the logs it was given, so treat a Report like the logs.
package link
