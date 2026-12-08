// Command loadgen is the closed-loop HTTP load generator behind BENCHMARKS.md.
//
//	go run tools/loadgen/main.go -url http://auth-service:8005/realms/lokoon/protocol/openid-connect/certs -c 200 -n 50000
//	go run tools/loadgen/main.go -url .../token -method POST -basic client:secret -body grant_type=client_credentials -c 200 -n 10000
//
// Several -url values (comma-separated) are used round-robin, e.g. one per replica.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	urls := flag.String("url", "", "target URL(s), comma-separated for round-robin")
	method := flag.String("method", "GET", "HTTP method")
	body := flag.String("body", "", "form-encoded request body")
	basic := flag.String("basic", "", "user:pass for HTTP Basic auth")
	bearer := flag.String("bearer", "", "Bearer token")
	c := flag.Int("c", 100, "concurrent workers")
	n := flag.Int("n", 10000, "total requests")
	flag.Parse()
	if *urls == "" {
		flag.Usage()
		os.Exit(2)
	}
	targets := strings.Split(*urls, ",")

	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{MaxIdleConns: *c * 2, MaxIdleConnsPerHost: *c * 2},
	}
	user, pass, _ := strings.Cut(*basic, ":")
	var next atomic.Int64
	lat := make([]time.Duration, *n)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= *n {
					return
				}
				req, _ := http.NewRequest(*method, targets[i%len(targets)], strings.NewReader(*body))
				if *body != "" {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if *basic != "" {
					req.SetBasicAuth(user, pass)
				}
				if *bearer != "" {
					req.Header.Set("Authorization", "Bearer "+*bearer)
				}
				t := time.Now()
				code := 0 // 0 = transport error / timeout
				if resp, err := client.Do(req); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					code = resp.StatusCode
				}
				lat[i] = time.Since(t)
				mu.Lock()
				codes[code]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	total := time.Since(start)
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	p := func(q float64) time.Duration { return lat[int(q*float64(len(lat)-1))].Round(10 * time.Microsecond) }
	fmt.Printf("requests=%d c=%d time=%s rps=%.0f p50=%s p95=%s p99=%s codes=%v\n",
		*n, *c, total.Round(time.Millisecond), float64(*n)/total.Seconds(), p(.50), p(.95), p(.99), codes)
}
