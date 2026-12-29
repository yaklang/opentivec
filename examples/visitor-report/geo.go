package main

import (
	"strings"

	"github.com/ip2location/ip2location-go"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// openGeo returns a lookup in an IP2Location BIN database. Lookups in fields that the
// database does not have, and all lookups when path is empty, return "".
func openGeo(path string) (func(ip string) string, error) {
	if path == "" {
		return func(string) string { return "" }, nil
	}
	db, err := ip2location.OpenDB(path)
	if err != nil {
		return nil, err
	}
	return func(ip string) string {
		rec, err := db.Get_all(ip)
		if err != nil {
			return ""
		}
		region, err := language.ParseRegion(rec.Country_short)
		if err != nil {
			return ""
		}
		parts := []string{display.Regions(language.Chinese).Name(region)}
		for _, field := range []string{rec.Region, rec.City} {
			if field != "" && field != "-" && !strings.Contains(field, "unavailable") {
				parts = append(parts, field)
			}
		}
		return strings.Join(parts, " · ")
	}, nil
}
