// Package httpkit 提供原始 socket 层 HTTP 发送能力。
// 关键点：绝不归一化 URL 里的 .. / \ / ?，由调用方完全控制请求行字节。
// 从 nemesiis-exp/internal/nemesiis 抽出通用网络层，并扩展支持 POST + body。
package httpkit

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Target 是 ParseTarget 的结果。
type Target struct {
	Scheme     string
	Host       string
	Port       int
	HostHeader string
}

// ParseTarget 解析 IP / host:port / 完整 URL，丢弃路径部分。portArg < 0 表示未指定。
func ParseTarget(target string, portArg int) (Target, error) {
	var res Target
	t := strings.TrimSpace(target)
	scheme := "http"
	if i := strings.Index(t, "://"); i >= 0 {
		scheme = strings.ToLower(t[:i])
		t = t[i+3:]
	}
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	host := ""
	var port *int
	if strings.HasPrefix(t, "[") {
		inside := t[1:]
		if j := strings.Index(inside, "]"); j >= 0 {
			host = inside[:j]
			rest := inside[j+1:]
			if strings.HasPrefix(rest, ":") {
				v, err := strconv.Atoi(rest[1:])
				if err != nil {
					return res, &SendError{Kind: "ValueError", Err: err}
				}
				port = &v
			}
		} else {
			host = inside
		}
	} else if strings.Count(t, ":") == 1 {
		i := strings.Index(t, ":")
		host = t[:i]
		p := t[i+1:]
		if p != "" {
			v, err := strconv.Atoi(p)
			if err != nil {
				return res, &SendError{Kind: "ValueError", Err: err}
			}
			port = &v
		}
	} else {
		host = t
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	finalPort := defaultPort
	if port != nil {
		finalPort = *port
	} else if portArg >= 0 {
		finalPort = portArg
	}
	hostHeader := host
	if finalPort != defaultPort {
		hostHeader = fmt.Sprintf("%s:%d", host, finalPort)
	}
	return Target{Scheme: scheme, Host: host, Port: finalPort, HostHeader: hostHeader}, nil
}

// SendError 携带 Python 侧异常类型名，便于打印 EXC <type>。
type SendError struct {
	Kind string
	Err  error
}

func (e *SendError) Error() string { return e.Err.Error() }
func (e *SendError) Unwrap() error { return e.Err }

// ErrorName 返回与 Python type(e).__name__ 对应的名字。
func ErrorName(err error) string {
	var se *SendError
	if errors.As(err, &se) {
		return se.Kind
	}
	return classify(err).(*SendError).Kind
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &SendError{Kind: "TimeoutError", Err: err}
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &SendError{Kind: "TimeoutError", Err: err}
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "refused"):
		return &SendError{Kind: "ConnectionRefusedError", Err: err}
	case strings.Contains(s, "no such host"), strings.Contains(s, "lookup "):
		return &SendError{Kind: "gaierror", Err: err}
	default:
		return &SendError{Kind: "OSError", Err: err}
	}
}

// rpartition 对齐 Python str.rpartition(sep)：无匹配时 ("", "", s)。
func rpartition(s, sep string) (string, string) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", s
	}
	return s[:i], s[i+len(sep):]
}

func latin1Encode(s string) ([]byte, error) {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 255 {
			return nil, fmt.Errorf("'latin-1' codec can't encode character '\\u%04x'", r)
		}
		b = append(b, byte(r))
	}
	return b, nil
}

func latin1Decode(b []byte) string {
	var out strings.Builder
	out.Grow(len(b))
	for _, c := range b {
		out.WriteRune(rune(c))
	}
	return out.String()
}

func setTimeout(c net.Conn, d time.Duration) {
	_ = c.SetDeadline(time.Now().Add(d))
}

// Request 用原始 socket 发送请求。method/path/body 字节完全由调用方给定。
// proxy 为空则直连；否则 HTTP 用 absolute-URI，HTTPS 先 CONNECT 再包 TLS。
// body 为空时不带 Content-Length；非空时按 latin-1 字节数设置。
func Request(method, host string, port int, path, body, proxy string, timeout time.Duration,
	extraHeaders []string, scheme string, hostHeader string) (string, error) {

	if hostHeader == "" {
		hostHeader = host
	}
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	targetHost, targetPort := host, port
	requestTarget := path

	if proxy != "" {
		pclean := strings.TrimSpace(proxy)
		if i := strings.Index(pclean, "://"); i >= 0 {
			pclean = pclean[i+3:]
		}
		if i := strings.Index(pclean, "/"); i >= 0 {
			pclean = pclean[:i]
		}
		ph, pp := rpartition(pclean, ":")
		tp := 80
		if pp != "" {
			v, err := strconv.Atoi(pp)
			if err != nil {
				return "", &SendError{Kind: "ValueError", Err: err}
			}
			tp = v
		}
		targetHost, targetPort = ph, tp
		netloc := host
		if port != defaultPort {
			netloc = fmt.Sprintf("%s:%d", host, port)
		}
		requestTarget = fmt.Sprintf("%s://%s%s", scheme, netloc, path)
	}

	// 请求头顺序完全由调用方通过 extraHeaders 控制，与文章报文逐字节一致。
	// extraHeaders 里的 "{LEN}" 占位符会替换为 body 的字节数（用于精确定位 Content-Length）。
	lines := []string{
		fmt.Sprintf("%s %s HTTP/1.1", method, requestTarget),
		fmt.Sprintf("Host: %s", hostHeader),
	}
	lines = append(lines, extraHeaders...)
	bodyLen := len(body)
	for i, line := range lines {
		lines[i] = strings.ReplaceAll(line, "{LEN}", strconv.Itoa(bodyLen))
	}
	// 兼容：有 body 但调用方未显式给出 Content-Length 时，补在末尾。
	if body != "" {
		hasCL := false
		for _, line := range lines {
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				hasCL = true
				break
			}
		}
		if !hasCL {
			lines = append(lines, fmt.Sprintf("Content-Length: %d", bodyLen))
		}
	}
	raw, err := latin1Encode(strings.Join(lines, "\r\n") + "\r\n\r\n" + body)
	if err != nil {
		return "", &SendError{Kind: "UnicodeEncodeError", Err: err}
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", classify(err)
	}
	var s net.Conn = conn
	defer func() { _ = s.Close() }()

	useProxy := proxy != ""
	if useProxy && scheme == "https" {
		connectHost := fmt.Sprintf("%s:%d", host, port)
		creq, err := latin1Encode(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
			connectHost, connectHost))
		if err != nil {
			return "", &SendError{Kind: "UnicodeEncodeError", Err: err}
		}
		setTimeout(s, timeout)
		if _, err := s.Write(creq); err != nil {
			return "", classify(err)
		}
		var hdr []byte
		for !bytes.Contains(hdr, []byte("\r\n\r\n")) {
			d := make([]byte, 4096)
			setTimeout(s, timeout)
			n, err := s.Read(d)
			if err != nil || n == 0 {
				break
			}
			hdr = append(hdr, d[:n]...)
		}
		first := hdr
		if i := bytes.Index(hdr, []byte("\r\n")); i >= 0 {
			first = hdr[:i]
		}
		if !bytes.Contains(first, []byte(" 200 ")) {
			return "", &SendError{Kind: "RuntimeError",
				Err: fmt.Errorf("proxy CONNECT failed: %q", first)}
		}
		ts := tls.Client(s, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		setTimeout(ts, timeout)
		if err := ts.Handshake(); err != nil {
			return "", classify(err)
		}
		s = ts
		originLines := append([]string{fmt.Sprintf("%s %s HTTP/1.1", method, path)}, lines[1:]...)
		raw, err = latin1Encode(strings.Join(originLines, "\r\n") + "\r\n\r\n" + body)
		if err != nil {
			return "", &SendError{Kind: "UnicodeEncodeError", Err: err}
		}
	} else if scheme == "https" {
		ts := tls.Client(s, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		setTimeout(ts, timeout)
		if err := ts.Handshake(); err != nil {
			return "", classify(err)
		}
		s = ts
	}

	setTimeout(s, timeout)
	if _, err := s.Write(raw); err != nil {
		return "", classify(err)
	}
	var buf []byte
	for {
		d := make([]byte, 65536)
		setTimeout(s, timeout)
		n, err := s.Read(d)
		if n > 0 {
			buf = append(buf, d[:n]...)
		}
		if err != nil || n == 0 {
			break
		}
	}
	return latin1Decode(buf), nil
}

// Get 是 Request 的 GET 快捷方式。
func Get(host string, port int, path string, proxy string, timeout time.Duration,
	extraHeaders []string, scheme string, hostHeader string) (string, error) {
	return Request("GET", host, port, path, "", proxy, timeout, extraHeaders, scheme, hostHeader)
}

// Post 是 Request 的 POST 快捷方式。
func Post(host string, port int, path, body string, proxy string, timeout time.Duration,
	extraHeaders []string, scheme string, hostHeader string) (string, error) {
	return Request("POST", host, port, path, body, proxy, timeout, extraHeaders, scheme, hostHeader)
}

// StatusLine 返回响应第一行。
func StatusLine(resp string) string {
	if resp == "" {
		return "(no response)"
	}
	return strings.Split(resp, "\r\n")[0]
}

// Dechunk 剥离响应头与 chunked 分帧，返回 body。在 latin-1 字节上操作。
func Dechunk(resp string) string {
	raw := []byte(resp)
	for i := range raw {
		if raw[i] > 255 {
			raw[i] = byte(raw[i])
		}
	}
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i < 0 {
		return ""
	}
	head, body := raw[:i], raw[i+4:]
	if bytes.Contains(bytes.ToLower(head), []byte("transfer-encoding: chunked")) {
		var out []byte
		pos := 0
		for pos < len(body) {
			rel := bytes.Index(body[pos:], []byte("\r\n"))
			if rel < 0 {
				break
			}
			eol := pos + rel
			n, err := strconv.ParseInt(strings.TrimSpace(string(body[pos:eol])), 16, 64)
			if err != nil {
				break
			}
			if n == 0 {
				break
			}
			start := eol + 2
			end := start + int(n)
			if end > len(body) {
				end = len(body)
			}
			out = append(out, body[start:end]...)
			pos = end + 2
		}
		return latin1Decode(out)
	}
	return latin1Decode(body)
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Unquote 对应 urllib.parse.unquote()：%XX 解成字节后按 UTF-8 解码（replace）。
func Unquote(s string) string {
	var b []byte
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				b = append(b, hi<<4|lo)
				i += 3
				continue
			}
		}
		b = append(b, s[i])
		i++
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// UnquoteLen 按 Unicode 码点计数。
func UnquoteLen(s string) int {
	return utf8.RuneCountInString(Unquote(s))
}
