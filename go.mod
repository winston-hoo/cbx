module cbx

go 1.27.5

require (
	github.com/TheTitanrain/w32 v0.0.0-20180517000239-4f5cfb03fabf
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/sqweek/dialog v0.0.0-20260123140253-64c163d53aac
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect

replace github.com/jchv/go-webview2 => ./third_party/go-webview2
