package app

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestHandleMonitorTrafficConcurrentRequests(t *testing.T) {
	trafficMu.Lock()
	lastUp, lastDown, lastTime = 0, 0, time.Time{}
	trafficMu.Unlock()

	mihomo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"uploadTotal":1000,"downloadTotal":2000,"connections":[{}]}`))
	}))
	defer mihomo.Close()

	a := &App{cfg: Config{MihomoAPI: mihomo.URL}}
	const requests = 64
	var wg sync.WaitGroup
	errs := make(chan int, requests)
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/api/v1/monitor/traffic", nil)
			a.handleMonitorTraffic(recorder, request)
			if recorder.Code != http.StatusOK {
				errs <- recorder.Code
			}
		}()
	}
	wg.Wait()
	close(errs)
	for code := range errs {
		t.Errorf("concurrent traffic handler returned HTTP %d", code)
	}
}
