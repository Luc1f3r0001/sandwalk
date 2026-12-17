package inventory

import "testing"

func TestItemName(t *testing.T) {
	cases := []struct{ name, bid, path, want string }{
		{"‎", "com.apple.MediaRemoteUI", "/System/Library/CoreServices/MediaRemoteUI.app", "com.apple.MediaRemoteUI"},
		{"‎", "", "/System/Library/CoreServices/MediaRemoteUI.app/", "MediaRemoteUI.app"},
		{"‎‏ ", "‎", "", ""},
		{"", "", "", ""},
		{"Slack", "com.tinyspeck.slackmacgap", "/Applications/Slack.app", "Slack"},
		{"café ☕", "", "", "café ☕"},
	}
	for _, c := range cases {
		if got := itemName(c.name, c.bid, c.path); got != c.want {
			t.Errorf("itemName(%q,%q,%q) = %q, want %q", c.name, c.bid, c.path, got, c.want)
		}
	}
}

func TestToItemsSkipsBlankAndFallsBack(t *testing.T) {
	rows := []map[string]string{
		{"name": "‎", "bundle_identifier": "com.apple.MediaRemoteUI", "source": "apps"},
		{"name": "‎", "source": "apps"},
		{"name": "Slack", "source": "apps"},
	}
	items := toItems(rows)
	if len(items) != 2 || items[0].Name != "com.apple.MediaRemoteUI" || items[1].Name != "Slack" {
		t.Fatalf("toItems = %+v", items)
	}
}
