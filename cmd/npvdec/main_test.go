package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const npvOpenFixture = "NPVO1\n" + `{"configs":[{"name":"Demo","address":"demo.example:443","v2rayProfile":{` +
	`"configType":5,"remarks":"npvs1:RGVtbyIs","server":"npvs1:ZGVtby5leGFtcGxl","serverPort":"npvs1:NDQz",` +
	`"password":"npvs1:MDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAw","method":"npvs1:bm9uZQ==",` +
	`"network":"npvs1:d3M=","host":"npvs1:ZGVtby5leGFtcGxl","path":"npvs1:L3dz","security":"npvs1:dGxz",` +
	`"sni":"npvs1:ZGVtby5leGFtcGxl","alpn":"npvs1:aHR0cC8xLjE=","fingerPrint":"npvs1:Y2hyb21l",` +
	`"insecure":false,"tlsAllowInsecure":false}}]}`

func TestRunBatchDecryptor(t *testing.T) {
	tmp := t.TempDir()
	inDir := filepath.Join(tmp, "raw")
	outDir := filepath.Join(tmp, "decrypted")
	pwPath := filepath.Join(tmp, "passwords.json")
	repPath := filepath.Join(tmp, "report.json")

	if err := os.MkdirAll(inDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sampleName := "1001_42_demo.npvs"
	if err := os.WriteFile(filepath.Join(inDir, sampleName), []byte(npvOpenFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwPath, []byte(`{"*":["unused"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := run(inDir, outDir, pwPath, repPath)
	if err != nil {
		t.Fatalf("run() failed: %v", err)
	}
	if rep.Total != 1 || rep.Succeeded != 1 || rep.Failed != 0 || rep.SkippedPassword != 0 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}

	outBytes, err := os.ReadFile(filepath.Join(outDir, "1001_42_demo.txt"))
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !strings.Contains(string(outBytes), "vless://00000000-0000-0000-0000-000000000000@demo.example:443") {
		t.Fatalf("output missing expected vless URI:\n%s", string(outBytes))
	}

	repBytes, err := os.ReadFile(repPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var parsed Report
	if err := json.Unmarshal(repBytes, &parsed); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	if parsed.Succeeded != 1 || len(parsed.Items) != 1 || !parsed.Items[0].OK {
		t.Fatalf("unexpected report file: %+v", parsed)
	}
}
