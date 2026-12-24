package inline

import (
	"net/http"
	"strings"
	"time"
)

// Watch calls stuck once if the plugin's own sniff endpoint at url stops answering: three questions in a row without an answer. Zoraxy
// waits for that answer without a time limit but lets requests pass when nobody listens, so a plugin that is stuck must end itself. It
// cannot help when the whole process is stopped from outside.
func Watch(url string, every, limit time.Duration, stuck func(error)) {
	client := &http.Client{Timeout: limit}
	for failed := 0; ; time.Sleep(every) {
		resp, err := client.Post(url, "application/json", strings.NewReader("{}"))
		if err == nil {
			resp.Body.Close()
			failed = 0
			continue
		}
		if failed++; failed == 3 {
			stuck(err)
			return
		}
	}
}
