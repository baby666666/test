package control

import "testing"

func TestFailedBuildMayOnlyReleaseUnusedInvite(t *testing.T) {
	s, _ := fixture(t)
	unused := invitation(t, s)
	if s.store.State.Invites[digest(unused)] == nil {
		t.Fatal("fixture invitation missing")
	}
	result := request(s.AdminHandler(), "POST", "/admin/invites/release", map[string]string{"invite": unused}, "")
	requireCode(t, result, 200)
	if s.store.State.Invites[digest(unused)] != nil {
		t.Fatal("unused failed build invite survived cleanup")
	}
	requireCode(t, request(s.AdminHandler(), "POST", "/admin/invites/release", map[string]string{"invite": unused}, ""), 200)
	req, auth := registration(t, s)
	requireCode(t, request(s.PublicHandler(), "POST", "/v1/enroll", req, ""), 200)
	consumed := request(s.AdminHandler(), "POST", "/admin/invites/release", map[string]string{"invite": req["invite"]}, "")
	requireCode(t, consumed, 200)
	if s.store.State.Invites[digest(req["invite"])] == nil {
		t.Fatal("consumed invitation was revoked")
	}
	requireCode(t, request(s.PublicHandler(), "GET", "/v1/config", nil, auth), 200)
	requireCode(t, request(s.PublicHandler(), "POST", "/admin/invites/release", map[string]string{"invite": req["invite"]}, ""), 404)
}
