package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type config struct {
	Username string `json:"username"`
	Password string `json:"password"`
	ProbeURL string `json:"probe_url"`
	Loop     bool   `json:"loop"`
	Interval string `json:"interval"`
}

func loadConfig(path string) (*config, error) {
	cfg := &config{
		ProbeURL: defaultProbe,
		Loop:     true,
		Interval: "30s",
	}
	useDefault := path == ""
	if useDefault {
		executable, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate config: %w", err)
		}
		path = filepath.Join(filepath.Dir(executable), "wificity.json")
	}
	file, err := os.Open(path)
	if useDefault && errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if cfg == nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return nil, fmt.Errorf("config %q must contain exactly one JSON object", path)
	}
	return cfg, nil
}

func (cfg *config) validateCredentials() error {
	if cfg.Username == "" {
		return errors.New("set username in the JSON config")
	}
	if cfg.Password == "" {
		return errors.New("set password in the JSON config")
	}
	return nil
}
