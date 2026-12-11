module github.com/yaklang/opentivec/examples/e2e-server

go 1.26.0

require (
	github.com/redis/go-redis/v9 v9.24.1
	github.com/yaklang/opentivec v0.0.0
	github.com/yaklang/opentivec/store/redis v0.0.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/yaklang/opentivec => ../..
	github.com/yaklang/opentivec/store/redis => ../../store/redis
)
