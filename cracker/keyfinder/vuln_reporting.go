package keyfinder

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// safeAppendVulnFinding records vulnerability indicators without exfiltrating secrets.
// It is intentionally "detection-only": it logs URL/path and a short details string.
func (kf *KeyFinder) safeAppendVulnFinding(kind, targetURL, targetPath, details string) {
	details = strings.ReplaceAll(details, "\n", " ")
	line := fmt.Sprintf(
		"%s [%s] url=%s path=%s details=%s\n",
		time.Now().UTC().Format(time.RFC3339),
		kind,
		targetURL,
		targetPath,
		details,
	)

	f, err := os.OpenFile("vuln_report.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

func safeContainsAny(content string, needles []string) (bool, string) {
	lc := strings.ToLower(content)
	for _, n := range needles {
		if n == "" {
			continue
		}
		if strings.Contains(lc, strings.ToLower(n)) {
			return true, n
		}
	}
	return false, ""
}

