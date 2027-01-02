/*
Merlin is a post-exploitation command and control framework.
Copyright (C) 2026 Russel Van Tuyl
This file is part of Merlin and is licensed under GPLv3 or later.
*/
package build

import (
	"fmt"
	"net/url"
	"strings"
)

// nativeParameters validates the native transport and wire settings before they reach linker flags.
func nativeParameters(p map[string]interface{}) (protocol, psk, transforms, auth string, err error) {
	get := func(name string) (string, error) {
		v, ok := p[name].(string)
		if !ok || v == "" {
			return "", fmt.Errorf("merlin_c2 requires %s", name)
		}
		if strings.ContainsAny(v, "\"\\\r\n\x00") {
			return "", fmt.Errorf("invalid %s", name)
		}
		return v, nil
	}
	if protocol, err = get("protocol"); err != nil {
		return
	}
	if psk, err = get("native_psk"); err != nil {
		return
	}
	if transforms, err = get("transforms"); err != nil {
		return
	}
	if auth, err = get("authenticator"); err != nil {
		return
	}
	if !map[string]bool{"http": true, "https": true, "h2": true, "h2c": true, "http3": true}[protocol] {
		err = fmt.Errorf("invalid native protocol %q", protocol)
		return
	}
	if auth != "opaque" && auth != "none" {
		err = fmt.Errorf("invalid native authenticator %q", auth)
		return
	}
	for _, t := range strings.Split(transforms, ",") {
		if !map[string]bool{"aes": true, "base64-byte": true, "base64-string": true, "gob-base": true, "gob-string": true, "hex-byte": true, "hex-string": true, "jwe": true, "rc4": true, "xor": true}[t] {
			err = fmt.Errorf("invalid native transform %q", t)
			return
		}
	}
	if !strings.HasSuffix(transforms, "gob-base") {
		err = fmt.Errorf("native transforms must end in gob-base")
		return
	}
	port, ok := p["callback_port"].(float64)
	if !ok || port < 1 || port > 65535 || port != float64(int(port)) {
		err = fmt.Errorf("invalid callback_port")
		return
	}
	host, hostErr := get("callback_host")
	if hostErr != nil {
		err = hostErr
		return
	}
	u, parseErr := url.Parse(host)
	if parseErr != nil || u.Host == "" || u.Hostname() == "" || u.Port() != "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		err = fmt.Errorf("invalid callback_host")
		return
	}
	want := "http"
	if protocol == "https" || protocol == "h2" || protocol == "http3" {
		want = "https"
	}
	if u.Scheme != want {
		err = fmt.Errorf("protocol %s requires %s callback_host", protocol, want)
		return
	}
	for name, value := range p {
		switch v := value.(type) {
		case string:
			if strings.ContainsAny(v, "\"\\\r\n\x00") {
				err = fmt.Errorf("invalid %s", name)
				return
			}
		case map[string]interface{}:
			for k, raw := range v {
				if name == "headers" && strings.EqualFold(strings.TrimSpace(k), "X-Mythic-Payload-UUID") {
					err = fmt.Errorf("X-Mythic-Payload-UUID is reserved for Mythic's build identity")
					return
				}
				str, ok := raw.(string)
				if !ok || strings.ContainsAny(k+str, "\"\\\r\n\x00") {
					err = fmt.Errorf("invalid %s", name)
					return
				}
			}
		}
	}
	return
}

// safeBuildArgs removes linker settings, which include the native PSK, from diagnostics.
func safeBuildArgs(args []string) []string {
	safe := append([]string(nil), args...)
	for i := 0; i < len(safe)-1; i++ {
		if safe[i] == "-ldflags" {
			safe[i+1] = "[redacted linker settings]"
			i++
		}
	}
	return safe
}

func redactBuildOutput(output, secret string) string {
	if secret == "" {
		return output
	}
	return strings.ReplaceAll(output, secret, "[redacted]")
}
