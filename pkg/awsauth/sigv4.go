package awsauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SignRequest signs an outbound AWS HTTP request (JSON RPC, REST, or Query API) using AWS Signature Version 4.
func SignRequest(req *http.Request, payload []byte, creds Credentials, region, service string, now time.Time) {
	nowUTC := now.UTC()
	dateStamp := nowUTC.Format("20060102")
	amzDate := nowUTC.Format("20060102T150405Z")
	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])

	if req.Host == "" && req.URL != nil {
		req.Host = req.URL.Host
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	} else {
		req.Header.Del("X-Amz-Security-Token")
	}

	// Dynamically collect host + every x-amz-* header present on req.Header.
	hdrVals := make(map[string][]string, len(req.Header)+1)
	hdrVals["host"] = []string{canonicalHeaderValue(req.Host)}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if !strings.HasPrefix(lk, "x-amz-") {
			continue
		}
		for _, v := range vs {
			hdrVals[lk] = append(hdrVals[lk], canonicalHeaderValue(v))
		}
	}

	signedKeys := make([]string, 0, len(hdrVals))
	for k := range hdrVals {
		signedKeys = append(signedKeys, k)
	}
	sort.Strings(signedKeys)

	var canonHdrs strings.Builder
	for _, k := range signedKeys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(strings.Join(hdrVals[k], ","))
		canonHdrs.WriteByte('\n')
	}
	signedHeaders := strings.Join(signedKeys, ";")

	canonPath := canonicalURIPath(req, service)
	canonQuery := canonicalQueryString(req)

	canonicalReq := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHdrs.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	cSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(cSum[:]),
	}, "\n")

	kDate := hmacSum([]byte("AWS4"+creds.SecretAccessKey), dateStamp)
	kRegion := hmacSum(kDate, region)
	kService := hmacSum(kRegion, service)
	kSigning := hmacSum(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSum(kSigning, sts))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, scope, signedHeaders, sig,
	))
}

// canonicalHeaderValue trims leading/trailing whitespace and collapses sequential internal spaces
// per AWS SigV4 CanonicalHeaders specification.
func canonicalHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if !strings.Contains(v, "  ") && !strings.ContainsAny(v, "\t\r\n") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	inSpace := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func isSigV4Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~'
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// canonicalURIPath builds the SigV4 canonical URI from req.URL.EscapedPath(),
// preserving pre-encoded sequences (such as %2F), normalizing to RFC 3986 SigV4
// unreserved rules, and double-encoding percent escapes for non-S3 services.
func canonicalURIPath(req *http.Request, service string) string {
	if req == nil || req.URL == nil {
		return "/"
	}
	ep := req.URL.EscapedPath()
	if ep == "" || ep == "/" {
		return "/"
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}

	// Pass 1: RFC 3986 normalization preserving '/' and valid pre-encoded %XX sequences (e.g. %2F).
	var single strings.Builder
	single.Grow(len(ep))
	for i := 0; i < len(ep); i++ {
		c := ep[i]
		if c == '/' || isSigV4Unreserved(c) {
			single.WriteByte(c)
			continue
		}
		if c == '%' && i+2 < len(ep) {
			hi, ok1 := fromHex(ep[i+1])
			lo, ok2 := fromHex(ep[i+2])
			if ok1 && ok2 {
				b := (hi << 4) | lo
				if isSigV4Unreserved(b) {
					single.WriteByte(b)
				} else {
					fmt.Fprintf(&single, "%%%02X", b)
				}
				i += 2
				continue
			}
		}
		fmt.Fprintf(&single, "%%%02X", c)
	}

	norm := single.String()
	if strings.EqualFold(service, "s3") {
		return norm
	}

	// Pass 2: AWS SigV4 requires double-encoding URI segments for non-S3 services
	// (every '%' from pass 1 becomes '%25', while '/' and unreserved bytes stay intact).
	if !strings.ContainsRune(norm, '%') {
		return norm
	}
	var dbl strings.Builder
	dbl.Grow(len(norm) + 8)
	for i := 0; i < len(norm); i++ {
		if norm[i] == '%' {
			dbl.WriteString("%25")
		} else {
			dbl.WriteByte(norm[i])
		}
	}
	return dbl.String()
}

func canonicalQueryString(req *http.Request) string {
	if req == nil || req.URL == nil || req.URL.RawQuery == "" {
		return ""
	}
	rawParts := strings.Split(req.URL.RawQuery, "&")
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		kRaw, vRaw, _ := strings.Cut(part, "=")
		k, err := url.QueryUnescape(kRaw)
		if err != nil {
			k = kRaw
		}
		v, err := url.QueryUnescape(vRaw)
		if err != nil {
			v = vRaw
		}
		pairs = append(pairs, kv{k: URIEncode(k), v: URIEncode(v)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

// URIEncode percent-encodes a string strictly per AWS SigV4 / RFC 3986 unreserved character rules.
func URIEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isSigV4Unreserved(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func uriEncode(s string) string {
	return URIEncode(s)
}

func hmacSum(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
