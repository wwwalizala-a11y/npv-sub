package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"Pantegnos/internal/modules"
	_ "Pantegnos/internal/modules/impl"
)

type ReportItem struct {
	File   string `json:"file"`
	Module string `json:"module,omitempty"`
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

type Report struct {
	Total           int          `json:"total"`
	Succeeded       int          `json:"succeeded"`
	Failed          int          `json:"failed"`
	SkippedPassword int          `json:"skipped_password"`
	Items           []ReportItem `json:"items"`
}

func main() {
	inputDir := flag.String("input", "work/raw", "input directory containing encrypted config files")
	outputDir := flag.String("output", "work/decrypted", "output directory for decrypted .txt files")
	passwordsFile := flag.String("passwords", "", "optional JSON file mapping filename -> []string candidate passwords")
	reportFile := flag.String("report", "", "optional JSON path to write decryption summary report")
	flag.Parse()

	rep, err := run(*inputDir, *outputDir, *passwordsFile, *reportFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "npvdec error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("npvdec: total=%d succeeded=%d failed=%d skipped_password=%d\n",
		rep.Total, rep.Succeeded, rep.Failed, rep.SkippedPassword)
}

func run(inputDir, outputDir, passwordsFile, reportFile string) (Report, error) {
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return Report{}, fmt.Errorf("create output dir: %w", err)
	}

	pwMap, err := loadPasswords(passwordsFile)
	if err != nil {
		return Report{}, err
	}

	entries, err := os.ReadDir(inputDir)
	if err != nil {
		if os.IsNotExist(err) {
			rep := Report{Items: []ReportItem{}}
			if reportFile != "" {
				if wErr := writeReport(reportFile, rep); wErr != nil {
					return rep, wErr
				}
			}
			return rep, nil
		}
		return Report{}, fmt.Errorf("read input dir: %w", err)
	}

	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	rep := Report{Items: make([]ReportItem, 0, len(files))}
	for _, name := range files {
		rep.Total++
		item, skippedPw := processOne(filepath.Join(inputDir, name), name, outputDir, candidatesFor(pwMap, name))
		rep.Items = append(rep.Items, item)
		if item.OK {
			rep.Succeeded++
		} else if skippedPw {
			rep.SkippedPassword++
		} else {
			rep.Failed++
		}
	}

	if reportFile != "" {
		if err := writeReport(reportFile, rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func processOne(path, name, outputDir string, candidates []string) (ReportItem, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ReportItem{File: name, Error: err.Error()}, false
	}

	ext := filepath.Ext(name)
	lookupName := strings.TrimSuffix(name, ext) + strings.ToLower(ext)
	mod, proto, payload := modules.Lookup(lookupName, data)
	if mod == nil {
		return ReportItem{File: name, Error: "unsupported file type"}, false
	}

	needsPw := mod.NeedsPassword != nil && mod.NeedsPassword(proto, payload)
	reqBase := modules.Request{
		FileName: lookupName,
		Data:     data,
		Proto:    proto,
		Payload:  payload,
	}

	var res modules.Result
	var decErr error

	if needsPw {
		if len(candidates) == 0 {
			return ReportItem{
				File:   name,
				Module: mod.Name,
				Error:  "password required (no candidates found)",
			}, true
		}
		res, decErr = tryPasswords(mod, reqBase, candidates)
		if decErr != nil {
			return ReportItem{
				File:   name,
				Module: mod.Name,
				Error:  decErr.Error(),
			}, true
		}
	} else {
		res, decErr = mod.Decrypt(reqBase)
		if decErr != nil && len(candidates) > 0 {
			if res2, err2 := tryPasswords(mod, reqBase, candidates); err2 == nil {
				res = res2
				decErr = nil
			}
		}
		if decErr != nil {
			return ReportItem{
				File:   name,
				Module: mod.Name,
				Error:  decErr.Error(),
			}, false
		}
	}

	outName := strings.TrimSuffix(name, ext) + ".txt"
	outPath := filepath.Join(outputDir, outName)
	if err := os.WriteFile(outPath, []byte(res.Text), 0o644); err != nil {
		return ReportItem{
			File:   name,
			Module: mod.Name,
			Error:  fmt.Sprintf("write output: %v", err),
		}, false
	}

	return ReportItem{
		File:   name,
		Module: mod.Name,
		OK:     true,
		Output: outName,
	}, false
}

func tryPasswords(mod *modules.Module, req modules.Request, candidates []string) (modules.Result, error) {
	var lastErr error
	for _, pw := range candidates {
		if pw == "" {
			continue
		}
		req.Password = pw
		res, err := mod.Decrypt(req)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable password candidate")
	}
	return modules.Result{}, lastErr
}

func loadPasswords(path string) (map[string][]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read passwords file: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var m map[string][]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse passwords json: %w", err)
	}
	return m, nil
}

func candidatesFor(pwMap map[string][]string, name string) []string {
	if len(pwMap) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{pwMap[name], pwMap["*"]} {
		for _, pw := range list {
			pw = strings.TrimSpace(pw)
			if pw != "" && !seen[pw] {
				seen[pw] = true
				out = append(out, pw)
			}
		}
	}
	return out
}

func writeReport(path string, rep Report) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create report dir: %w", err)
		}
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	return os.WriteFile(path, data, 0o644)
}
