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
	"os/exec"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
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

// randomToken は state / nonce 用のランダム文字列を作る（16 バイトを base64url、パディングなし）
func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// buildAuthURL は認可エンドポイントへの URL を組み立てる
func buildAuthURL(clientID, redirectURI, state, nonce, loginHint string) string {
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("response_type", "id_token")
	q.Set("response_mode", "form_post")
	q.Set("scope", "openid email")
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("nonce", nonce)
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

// formatParams はエラー表示用にパラメータを key=value の形で並べる
func formatParams(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := make([]string, 0, len(keys))
	for _, k := range keys {
		s = append(s, k+"="+strconv.Quote(params[k]))
	}
	return "{" + strings.Join(s, ", ") + "}"
}

// verify は認可レスポンスを検証して ID トークンを返す。params が nil ならタイムアウト
func verify(params map[string]string, state, nonce string) (string, error) {
	idToken, ok := params["id_token"]
	if !ok {
		if params == nil {
			return "", errors.New("authorization failed: timeout")
		}
		return "", fmt.Errorf("authorization failed: %s", formatParams(params))
	}
	if params["state"] != state {
		return "", errors.New("state mismatch")
	}
	got, err := jwtNonce(idToken)
	if err != nil {
		return "", fmt.Errorf("nonce mismatch: %w", err)
	}
	if got != nonce {
		return "", errors.New("nonce mismatch")
	}
	return idToken, nil
}

// isWSL は WSL 上で動いているかどうかを判定する
func isWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	b, err := os.ReadFile("/proc/version")
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}

// openBrowser は OS ごとのコマンドでブラウザを開く。
// 失敗しても URL は表示済みなので呼び出し側で致命的エラーにはしない
func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		name := "xdg-open"
		if isWSL() {
			if _, err := exec.LookPath("wslview"); err == nil {
				name = "wslview"
			}
		}
		cmd = exec.Command(name, u)
	}
	// 標準出力はトークン専用なので、子プロセスの出力は捨てる
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// requestParams は POST ならフォームボディ、GET ならクエリ文字列をパースする
// （エラーは GET のクエリで返ることがある）
func requestParams(r *http.Request) (map[string]string, error) {
	var values url.Values
	switch r.Method {
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		values = r.PostForm
	default:
		values = r.URL.Query()
	}
	params := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	return params, nil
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

	state, err := randomToken()
	if err != nil {
		fatalf("error: failed to generate state: %v", err)
	}
	nonce, err := randomToken()
	if err != nil {
		fatalf("error: failed to generate nonce: %v", err)
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatalf("error: failed to listen on %s: %v", addr, err)
	}

	// 最初に id_token か error を含んだリクエストのパラメータだけを受け取る
	resultCh := make(chan map[string]string, 1)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			params, err := requestParams(r)
			if err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			_, hasToken := params["id_token"]
			_, hasError := params["error"]
			if !hasToken && !hasError {
				// favicon などの余計なリクエストは読み飛ばす
				http.NotFound(w, r)
				return
			}
			if params["state"] != state {
				// 別のページなどから送られた state 不一致のリクエストで中断されないよう、読み飛ばして待ち続ける
				logf("ignored request with mismatched state")
				http.Error(w, "State mismatch", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if hasToken {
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

	redirectURI := "http://" + addr
	authURL := buildAuthURL(*clientID, redirectURI, state, nonce, *loginHint)
	logf("Open the following URL and sign in to Google:\n%s", authURL)
	if err := openBrowser(authURL); err != nil {
		logf("Failed to open browser: %v", err)
	}

	var result map[string]string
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
