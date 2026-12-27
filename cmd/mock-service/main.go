package main

import (
	"github.com/ThingsPanel/thingspanel-connector-tapo-local/internal/fixture"
	"log"
	"net/http"
	"os"
)

func main() {
	addr := os.Getenv("MOCK_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18081"
	}
	model := os.Getenv("MOCK_MODEL")
	if model == "" {
		model = "P110"
	}
	log.Fatal(http.ListenAndServe(addr, &fixture.Device{Model: model, MACAddr: os.Getenv("MOCK_MAC")}))
}
