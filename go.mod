module github.com/PQAuth/pqauth-auth-svr

go 1.25.1

require (
	github.com/PQAuth/pqauth-core v0.0.0-20260303101015-acbc3d999885
	github.com/PQAuth/pqauth-svr-core v0.0.0-20260303102817-34ccb0b27d23
)

replace (
	github.com/PQAuth/pqauth-core => ../pqauth-core
	github.com/PQAuth/pqauth-svr-core => ../pqauth-svr-core
)

require (
	github.com/cloudflare/circl v1.6.2 // indirect
	github.com/kasperdi/SPHINCSPLUS-golang v0.0.0-20231223193046-84468b93f7e9 // indirect
	github.com/zhenfeizhang/falcon-go v0.0.0-20250221155903-e39900011660 // indirect
	golang.org/x/crypto v0.46.0 // indirect
	golang.org/x/sys v0.39.0 // indirect
)
