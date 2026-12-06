// Command smbd-e2e-report reads `go test -json` output, prints the plain test
// log, and reports every failed test as a GitHub Actions error annotation so
// failures are readable from the run summary. It exits non-zero unless every
// package passed.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type event struct {
	Action  string
	Package string
	Test    string
	Output  string
	Elapsed float64
}

type result struct {
	test, action string
	elapsed      float64
}

func main() {
	output := map[string]*strings.Builder{}
	failed, passed := 0, 0
	var results []result
	var started []string
	finished := map[string]bool{}
	s := bufio.NewScanner(os.Stdin)
	s.Buffer(make([]byte, 1<<20), 16<<20)
	for s.Scan() {
		var e event
		if err := json.Unmarshal(s.Bytes(), &e); err != nil {
			fmt.Println(s.Text())
			continue
		}
		key := e.Package + " " + e.Test
		if e.Test != "" && e.Action == "run" {
			started = append(started, key)
		}
		if e.Test != "" && (e.Action == "pass" || e.Action == "fail" || e.Action == "skip") {
			results = append(results, result{e.Test, e.Action, e.Elapsed})
			finished[key] = true
		}
		switch e.Action {
		case "output":
			fmt.Print(e.Output)
			// Tests mark lines for the run summary with "NOTICE: ".
			if _, msg, ok := strings.Cut(e.Output, "NOTICE: "); ok {
				fmt.Printf("::notice title=%s::%s\n", strings.ReplaceAll(e.Test, ":", "%3A"), strings.TrimSpace(msg))
			}
			b := output[key]
			if b == nil {
				b = &strings.Builder{}
				output[key] = b
			}
			b.WriteString(e.Output)
		case "fail":
			if e.Test == "" {
				failed++
				// A timeout panic ends the binary without fail events for
				// the tests that were running; their output ends with it.
				for _, k := range started {
					if !finished[k] && output[k] != nil {
						annotateTail("unfinished: "+strings.TrimPrefix(k, e.Package+" "), output[k].String())
					}
				}
			}
			title := e.Test
			if title == "" {
				title = e.Package
			}
			log := ""
			if b := output[key]; b != nil {
				log = b.String()
			}
			annotate(title, log)
		case "pass":
			if e.Test == "" {
				passed++
			}
		}
	}
	writeSummary(results)
	if failed > 0 || passed == 0 {
		os.Exit(1)
	}
}

// writeSummary appends a table of test results to the job summary.
func writeSummary(results []result) {
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" || len(results) == 0 {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "| Test | Result | Seconds |\n|---|---|---:|\n")
	for _, r := range results {
		fmt.Fprintf(f, "| %s | %s | %.1f |\n", r.test, r.action, r.elapsed)
	}
}

// annotateTail reports the end of a log, where a panic or hang shows.
func annotateTail(title, log string) {
	if len(log) > 3800 {
		log = strings.ToValidUTF8(log[len(log)-3800:], "")
	}
	annotate(title, log)
}

func annotate(title string, log string) {
	var keep []string
	for _, line := range strings.Split(log, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "=== ") {
			continue
		}
		keep = append(keep, strings.TrimRight(line, "\r"))
	}
	// Annotations are cut at about 4 KiB; keep the failure, which comes
	// before the server log excerpt.
	msg := strings.Join(keep, "\n")
	if len(msg) > 3800 {
		msg = strings.ToValidUTF8(msg[:3800], "") + "…"
	}
	r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	t := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	fmt.Printf("::error title=%s::%s\n", t.Replace(title), r.Replace(msg))
}
