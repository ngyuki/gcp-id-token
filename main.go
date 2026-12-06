package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/cli/browser"
)

const (
	authEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
	authTimeout  = 300 * time.Second
	defaultPort  = 8765
)

// version はリリース時に -ldflags "-X main.version=..." で埋め込む
var version = "dev"

// buildVersion は表示用のバージョンを返す。
// ldflags で埋め込まれていなければ、go install 時のモジュールのバージョンを使う
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

func fatalf(format string, a ...any) {
	logf(format, a...)
	os.Exit(1)
}

// buildAuthURL は認可エンドポイントへの URL を組み立てる
func buildAuthURL(clientID, redirectURI, state, nonce, loginHint string) string {
	q := url.Values{
		"client_id":     {clientID},
		"response_type": {"id_token"},
		"response_mode": {"form_post"},
		"scope":         {"openid email"},
		"redirect_uri":  {redirectURI},
		"state":         {state},
		"nonce":         {nonce},
	}
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	return authEndpoint + "?" + q.Encode()
}

// jwtNonce は JWT のペイロードから nonce を取り出す。
// nonce の確認用。署名は STS が検証するのでここでは検証しない
func jwtNonce(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", errors.New("malformed JWT")
	}
	// パディングの有無どちらでも受け付ける
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("parse JWT payload: %w", err)
	}
	return claims.Nonce, nil
}

// verify は認可レスポンスを検証して ID トークンを返す。params が nil ならタイムアウト
func verify(params url.Values, state, nonce string) (string, error) {
	if params == nil {
		return "", errors.New("authorization failed: timeout")
	}
	if !params.Has("id_token") {
		return "", fmt.Errorf("authorization failed: %v", params)
	}
	if params.Get("state") != state {
		return "", errors.New("state mismatch")
	}
	idToken := params.Get("id_token")
	got, err := jwtNonce(idToken)
	if err != nil {
		return "", fmt.Errorf("nonce mismatch: %w", err)
	}
	if got != nonce {
		return "", errors.New("nonce mismatch")
	}
	return idToken, nil
}

func main() {
	clientID := flag.String("client-id", "", "Google OAuth client `ID` (Web application type, required)")
	port := flag.Int("port", defaultPort, "loopback `port` registered as redirect URI")
	loginHint := flag.String("login-hint", "", "Google account `email` to sign in with")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		w := flag.CommandLine.Output()
		fmt.Fprintf(w, "Usage: %s -client-id ID [flags]\n\n", os.Args[0])
		fmt.Fprintf(w, "Print Google ID token for aws-vault web_identity_token_process.\n\n")
		fmt.Fprintf(w, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		// 標準出力はトークン専用なので標準エラーに出す
		logf("gcp-id-token %s", buildVersion())
		os.Exit(0)
	}
	if *clientID == "" {
		logf("flag -client-id is required")
		flag.Usage()
		os.Exit(2)
	}

	state := rand.Text()
	nonce := rand.Text()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatalf("error: failed to listen on %s: %v", addr, err)
	}

	// 最初に id_token か error を含んだリクエストのパラメータだけを受け取る
	resultCh := make(chan url.Values, 1)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// POST のフォームボディと GET のクエリの両方を見る（エラーは GET のクエリで返ることがある）
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			params := r.Form
			if !params.Has("id_token") && !params.Has("error") {
				// favicon などの余計なリクエストは読み飛ばす
				http.NotFound(w, r)
				return
			}
			if params.Get("state") != state {
				// 別のページなどから送られた state 不一致のリクエストで中断されないよう、読み飛ばして待ち続ける
				logf("ignored request with mismatched state")
				http.Error(w, "State mismatch", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if params.Has("id_token") {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("Signed in. You can close this tab."))
			} else {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte("Sign-in failed. See the terminal for details. You can close this tab."))
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case resultCh <- params:
			default:
			}
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logf("HTTP server error: %v", err)
		}
	}()

	authURL := buildAuthURL(*clientID, "http://"+addr, state, nonce, *loginHint)
	logf("Open the following URL and sign in to Google:\n%s", authURL)
	// 標準出力はトークン専用なので、ブラウザ起動コマンドの出力は標準エラーへ回す。
	// 起動コマンドの終了を待つので goroutine で呼び、失敗しても URL は表示済みなので致命的エラーにしない
	browser.Stdout = os.Stderr
	go func() {
		if err := browser.OpenURL(authURL); err != nil {
			logf("Failed to open browser: %v", err)
		}
	}()

	var result url.Values
	select {
	case result = <-resultCh:
	case <-time.After(authTimeout):
	}

	// レスポンスを返し切ってから停止する（Shutdown は処理中のリクエストの完了を待つ）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	srv.Shutdown(ctx)
	cancel()

	idToken, err := verify(result, state, nonce)
	if err != nil {
		fatalf("error: %s", err)
	}
	os.Stdout.WriteString(idToken)
}
