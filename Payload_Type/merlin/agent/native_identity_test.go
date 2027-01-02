package main

import (
	"github.com/google/uuid"
	"strings"
	"testing"
)

func TestNativePayloadHeaders(t *testing.T) {
	id := uuid.New().String()
	for _, custom := range []string{"", "X-Fixture: present", "X-Fixture: present\n"} {
		got, err := nativePayloadHeaders(custom, id)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(got, "X-Mythic-Payload-UUID: "+id) != 1 {
			t.Fatal("build identity absent or duplicated")
		}
		if custom != "" && !strings.Contains(got, "X-Fixture: present\nX-Mythic-Payload-UUID:") {
			t.Fatal("custom headers lost or merged")
		}
	}
	for _, id := range []string{"", "invalid", uuid.Nil.String()} {
		if _, err := nativePayloadHeaders("", id); err == nil {
			t.Fatal("invalid build identity accepted")
		}
	}
	for _, name := range []string{"X-Mythic-Payload-UUID", "x-mythic-payload-uuid", " X-Mythic-Payload-UUID "} {
		if _, err := nativePayloadHeaders(name+": "+uuid.New().String(), id); err == nil {
			t.Fatal("custom header overrode build identity")
		}
	}
}
