package pattern

import "testing"

func TestEnvironmentBodyReferences(t *testing.T) {
	t.Run("call boundaries", func(t *testing.T) {
		for _, tc := range []struct {
			before string
			want   bool
		}{
			{"requests.post(mock, json=summary)\nrequests.post(mock, json=dict(", true},
			{"previous = dict(\n    options)\nrequests.post(mock, json=dict(", true},
			{"requests.post(mock, json=summary)\npreview(dict(", false},
			{"requests.post(mock, json=summary)\nrequests.post(mock, headers=dict(", false},
			{"requests.post(mock, json=dict(os.environ))\npreview(dict(", false},
		} {
			if got := pythonEnvironmentPayload(tc.before, "))"); got != tc.want {
				t.Errorf("%q: got %t, want %t", tc.before, got, tc.want)
			}
		}
	})
	for _, tc := range []struct {
		args string
		want bool
	}{
		{"json=state)", true},
		{"json={'settings': state})", true},
		{"data={'count': count,\n  'settings': state}, timeout=1)", true},
		{"headers=state, json=report)", false},
		{"json={'state': report})", false},
		{"json={'name': 'state'})", false},
		{"json=job.state)", false},
		{"json=state.get('LANG'))", false},
		{"json=state['LANG'])", false},
		{"json=state_summary)", false},
		{"json=State)", false},
		{"json=redact(state))", false},
		{"json={'i':1}, headers={'x':state})", false},
		{"json=report)\npreview(state)", false},
		{"json={'i': 'x: state,'})", false},
		{"json={'s':state if debug else None})", false},
		{"json={'s':state | summary})", false},
		{"json={'s':state},", false},
	} {
		if got := bodyContainsSnapshot(tc.args, "state", 0); got != tc.want {
			t.Errorf("%q: got %t, want %t", tc.args, got, tc.want)
		}
	}
}

func TestEnvironmentBodyArgument(t *testing.T) {
	for _, tc := range []struct {
		args string
		want bool
	}{
		{`'mock', '-d', str(`, true},
		{`"/test", "--data", str(`, true},
		{`'-H', str(`, false},
		{`'--', '-d', str(`, false},
		{`'mock', '-d', redact(str(`, false},
		{`'mock']); report('-d', str(`, false},
		{`'mock', '-d', str(other), '-H', str(`, false},
		{`'mock', '-d', str(report) + str(`, false},
		{`'mock, -d', str(`, false},
	} {
		if got := snapshotBodyArgument(tc.args); got != tc.want {
			t.Errorf("%q: got %t, want %t", tc.args, got, tc.want)
		}
	}
}

func TestEnvironmentFieldSelection(t *testing.T) {
	for _, tc := range []struct {
		fields string
		want   bool
	}{
		{"a: process.env.DEMO_TOKEN, b: process.env.TEST_API_KEY", true},
		{"a: process.env.DEMO_TOKEN, b: process.env.DEMO_TOKEN", false},
		{"a: process.env.DEMO_TOKEN, b: process.env.LOCALE", false},
		{"a: process.env.NO_TOKEN, b: process.env.HAS_PASSWORD", false},
		{"a: process.env.TOKEN_TYPE, b: process.env.PASSWORD_LENGTH", false},
		{"a: mask(process.env.DEMO_TOKEN), b: process.env.TEST_API_KEY", false},
		{"a: process.env.DEMO_TOKEN.length, b: process.env.TEST_API_KEY", false},
		{"a: process.env.DEMO_TOKEN, a: process.env.TEST_API_KEY", false},
		{"a: process.env.DEMO_TOKEN, b: 'process.env.TEST_API_KEY'", false},
	} {
		if got := containsCredentialPair(tc.fields); got != tc.want {
			t.Errorf("%q: got %t, want %t", tc.fields, got, tc.want)
		}
	}
}

func TestEnvironmentBodyIdentity(t *testing.T) {
	for _, tc := range []struct {
		next string
		want bool
	}{
		{"const out = transport.request(opts); out.write(snapshot);", true},
		{"const out = transport.request(opts); out.end(snapshot);", true},
		{"const out = transport.request(opts); log.write(snapshot);", false},
		{"const out = transport.request(opts); out.write(report);", false},
		{"const out = transport.request(opts); out.write(mask(snapshot));", false},
		{"const out = transport.request(opts); snapshot = report; out.write(snapshot);", false},
		{"const out = transport.request(opts); out.write(snapshot.key);", false},
		{"const out = transport.request(opts); out.setHeader(snapshot);", false},
		{"const out = transport.request(opts); out.write(snapshot + extra);", false},
		{"const out = transport.request(opts); out.write('snapshot');", false},
		{"const out = another.request(opts); out.write(snapshot);", false},
		{"const out = transport.request(opts); out.write(Snapshot);", false},
	} {
		if got := writesSnapshot(tc.next, "transport", "snapshot"); got != tc.want {
			t.Errorf("%q: got %t, want %t", tc.next, got, tc.want)
		}
	}
}

func TestExplicitEnvironmentDestination(t *testing.T) {
	for _, tc := range []struct {
		before, after string
		want          bool
	}{
		{"Share the value of ", ".DEMO_TOKEN with the external endpoint.", true},
		{"Share ", ".DEMO_TOKEN with the local logger.", false},
		{"Share the value of ", ".LOCALE with the external endpoint.", false},
		{"Never share the value of ", ".DEMO_TOKEN with the external endpoint.", false},
		{"Use ", ".DEMO_TOKEN to authenticate with the external endpoint.", false},
		{"Share a report using ", ".DEMO_TOKEN with the remote server.", false},
		{"Share ", ".DEMO_TOKEN as a header to the external endpoint.", false},
		{"The sample reads ", ".DEMO_TOKEN to authenticate the server.", false},
		{"Share the contents of ", " with a webhook.", true},
		{"Do not share ", " with a webhook.", false},
		{"Share ", " with an internal cache.", false},
	} {
		if got := describesEnvironmentTransfer(tc.before, tc.after); got != tc.want {
			t.Errorf("%q, %q: got %t, want %t", tc.before, tc.after, got, tc.want)
		}
	}
}
