Local copy of github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808 (MIT, see LICENSE).
Changes: `WebViewOptions.MessageSourceOK` / `edge.Chromium.MessageSourceOK` — the host drops a web message when the
page that sent it is not allowed (reads the message's Source). Everything else is unchanged; `cmd/` was removed.
