package tzcheck

import "testing"

func TestCheckMismatch(t *testing.T) {
	if cc := CountryForZone("Europe/Moscow"); cc != "RU" {
		t.Fatalf("Europe/Moscow -> %q", cc)
	}
	if cc := CountryForZone("Europe/Amsterdam"); cc != "NL" {
		t.Fatalf("Europe/Amsterdam -> %q", cc)
	}
	t.Setenv("TZ", "Europe/Moscow")
	st := Check("NL")
	if !st.Mismatch || st.ZoneCountry != "RU" || st.IPCountry != "NL" {
		t.Fatalf("expected mismatch for Moscow vs NL, got %+v", st)
	}
	st2 := Check("RU")
	if st2.Mismatch {
		t.Fatalf("expected no mismatch for Moscow vs RU, got %+v", st2)
	}
}
