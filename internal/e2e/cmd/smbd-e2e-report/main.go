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
}

func main() {
	output := map[string]*strings.Builder{}
	failed, passed := 0, 0
	s := bufio.NewScanner(os.Stdin)
	s.Buffer(make([]byte, 1<<20), 16<<20)
	for s.Scan() {
		var e event
		if err := json.Unmarshal(s.Bytes(), &e); err != nil {
			fmt.Println(s.Text())
			continue
		}
		key := e.Package + " " + e.Test
		switch e.Action {
		case "output":
			fmt.Print(e.Output)
			b := output[key]
			if b == nil {
				b = &strings.Builder{}
				output[key] = b
			}
			b.WriteString(e.Output)
		case "fail":
			if e.Test == "" {
				failed++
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
	if failed > 0 || passed == 0 {
		os.Exit(1)
	}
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
