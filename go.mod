module github.com/nexryai/go-smbd

go 1.26.0

require (
	github.com/macos-fuse-t/go-smb2 v0.0.0-20260921092600-277a93004112
	golang.org/x/sys v0.50.0
)

require (
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/sirupsen/logrus v1.9.3 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/exp v0.0.0-20230817173708-d852ddb80c63 // indirect
)

replace github.com/macos-fuse-t/go-smb2 => ./third_party/go-smb2
