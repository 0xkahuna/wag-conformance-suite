// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
)

// RunHTTP uses a dedicated local test process, never an endpoint discovered in metadata.
// The logical HTTPS issuer and resource are independent of the loopback transport.
func RunHTTP(origin string, key *ecdsa.PrivateKey) (Report, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || origin != "http://"+u.Host {
		return Report{}, errors.New("expected a loopback HTTP origin without a path")
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return Report{}, errors.New("expected numeric loopback IP and port")
	}
	grant, err := wag.Sign(wag.Partition{Issuer: Issuer}, key, "build/7", Audience, Read+" "+Write, "Build", time.Now())
	if err != nil {
		return Report{}, err
	}
	client := &http.Client{Transport: &http.Transport{MaxResponseHeaderBytes: 32 << 10}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequest(r.Method, origin+r.URL.Path, r.Body)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		req.Header = r.Header.Clone()
		res, err := client.Do(req)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		closeErr := res.Body.Close()
		if err != nil || closeErr != nil || len(data) > 65536 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(res.StatusCode)
		if _, err := w.Write(data); err != nil {
			panic(http.ErrAbortHandler)
		}
	})
	report := Inventory("server")
	runServer(report, handler, key, grant, nil)
	return report, nil
}
