// Command image_digest reconstructs the single pinned TIMP Docker v2 image
// profile offline. It never reads a deployed config or executes the image.
package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const basePin = "sha256:6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33"

// Field order is part of the crane v0.20.6 JSON encoding. This projection
// is valid only after authenticating the exact base manifest and config.
type descriptor struct {
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
}

type manifest struct {
	Schema    int          `json:"schemaVersion"`
	MediaType string       `json:"mediaType"`
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
}

type configFile struct {
	Architecture string            `json:"architecture"`
	Created      string            `json:"created"`
	History      []json.RawMessage `json:"history"`
	OS           string            `json:"os"`
	Root         struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
	Config struct {
		Entrypoint, Env  []string
		Labels           map[string]string
		User, WorkingDir string
		ExposedPorts     map[string]struct{}
	} `json:"config"`
}

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func (d descriptor) matches(data []byte) bool {
	return int64(len(data)) == d.Size && digest(data) == d.Digest
}

type counter int64

func (n *counter) Write(data []byte) (int, error) {
	*n += counter(len(data))
	return len(data), nil
}

// Hash the uncompressed diff and the registry blob in one streaming pass.
func layer(r io.Reader) (string, descriptor, error) {
	raw, compressed := sha256.New(), sha256.New()
	var n counter
	w, err := gzip.NewWriterLevel(io.MultiWriter(compressed, &n), gzip.BestSpeed)
	if err != nil {
		return "", descriptor{}, err
	}
	if _, err = io.Copy(w, io.TeeReader(r, raw)); err != nil {
		return "", descriptor{}, err
	}
	if err = w.Close(); err != nil {
		return "", descriptor{}, err
	}
	return fmt.Sprintf("sha256:%x", raw.Sum(nil)), descriptor{
		MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip",
		Size:      int64(n), Digest: fmt.Sprintf("sha256:%x", compressed.Sum(nil)),
	}, nil
}

// Pin both policies in the image independently of operator metadata.
func setPrivatePolicy(c *configFile) {
	if c.Config.Labels == nil {
		c.Config.Labels = make(map[string]string)
	}
	c.Config.Labels["tee.launch_policy.log_redirect"] = "never"
	c.Config.Labels["tee.launch_policy.monitoring_memory_allow"] = "never"
}

func rebuild(base, config []byte, tar io.Reader) (string, error) {
	if digest(base) != basePin {
		return "", errors.New("unexpected vLLM base manifest")
	}
	var m manifest
	if err := json.Unmarshal(base, &m); err != nil {
		return "", err
	}
	if !m.Config.matches(config) {
		return "", errors.New("unexpected vLLM base config")
	}
	var c configFile
	if err := json.Unmarshal(config, &c); err != nil {
		return "", err
	}
	diff, blob, err := layer(tar)
	if err != nil {
		return "", err
	}
	c.Root.DiffIDs = append(c.Root.DiffIDs, diff)
	c.History = append(c.History, json.RawMessage(`{"created":"0001-01-01T00:00:00Z"}`))
	c.Config.Entrypoint = []string{"python3", "-I", "-B", "-u", "/opt/timp/private_worker.py"}
	c.Config.User = "0:0"
	c.Config.WorkingDir = "/opt/timp"
	c.Config.ExposedPorts = map[string]struct{}{"22/tcp": {}}
	setPrivatePolicy(&c)
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	m.Config.Size = int64(len(b))
	m.Config.Digest = digest(b)
	m.Layers = append(m.Layers, blob)
	result, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(os.Stderr, "diff %s\nblob %s (%d bytes)\nconfig %s (%d bytes)\n", diff, blob.Digest, blob.Size, m.Config.Digest, m.Config.Size)
	return digest(result), nil
}

func check(got, want string) error {
	if got == "" || got != want {
		return fmt.Errorf("image digest mismatch, reconstructed %s", got)
	}
	return nil
}

func run(args []string) error {
	if len(args) != 4 {
		return errors.New("usage: image_digest BASE_MANIFEST BASE_CONFIG TIMP_LAYER_TAR EXPECTED_SHA256")
	}
	base, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	config, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	tar, err := os.Open(args[2])
	if err != nil {
		return err
	}
	defer tar.Close()
	got, err := rebuild(base, config, tar)
	if err != nil {
		return err
	}
	if err = check(got, args[3]); err != nil {
		return err
	}
	fmt.Println(got)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
