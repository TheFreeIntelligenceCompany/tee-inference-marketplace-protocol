package main

import (
	"bytes"
	"testing"
)

func TestPinnedBase(t *testing.T) {
	if _, err := rebuild([]byte("{}"), nil, bytes.NewReader(nil)); err == nil {
		t.Fatal("accepted an unpinned manifest")
	}
}

func TestConfigurationBinding(t *testing.T) {
	config := []byte("base")
	d := descriptor{Size: int64(len(config)), Digest: digest(config)}
	if !d.matches(config) || d.matches([]byte("Base")) {
		t.Fatal("config digest was not enforced")
	}
	d.Size++
	if d.matches(config) {
		t.Fatal("ignored config size")
	}
}

func TestLayerBinding(t *testing.T) {
	raw := []byte("synthetic layer")
	diff, a, err := layer(bytes.NewReader(raw))
	if err != nil || diff != digest(raw) || a.Size == 0 || a.MediaType != "application/vnd.docker.image.rootfs.diff.tar.gzip" {
		t.Fatalf("unexpected layer %v %v %v", diff, a, err)
	}
	raw[0] ^= 1
	next, b, err := layer(bytes.NewReader(raw))
	if err != nil || diff == next || a.Digest == b.Digest {
		t.Fatalf("changed layer %v %v %v", next, b, err)
	}
}

func TestImagePin(t *testing.T) {
	pin := digest([]byte("manifest"))
	if check(pin, pin) != nil || check(pin, "") == nil || check(pin, digest([]byte("Manifest"))) == nil {
		t.Fatal("expected exact image pin")
	}
}

func TestPrivateMonitoringPolicy(t *testing.T) {
	c := configFile{}
	c.Config.Labels = map[string]string{
		"tee.launch_policy.monitoring_memory_allow": "always",
		"tee.launch_policy.log_redirect":            "always",
	}
	setPrivatePolicy(&c)
	if c.Config.Labels["tee.launch_policy.monitoring_memory_allow"] != "never" ||
		c.Config.Labels["tee.launch_policy.log_redirect"] != "never" {
		t.Fatal("the reconstructed image must prohibit operator memory monitoring and log redirection")
	}
}
