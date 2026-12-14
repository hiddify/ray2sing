package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
)

// spoof= in a TLS link sets sing-box's tls.spoof (a fake ClientHello with an allowed SNI before the
// real one), with its method; REALITY refuses spoof, so a REALITY link never carries it
// (hiddify-app#2773).
func TestTLSSpoofLink(t *testing.T) {
	out, err := VlessSingbox("vless://uuid@1.2.3.4:443?security=tls&sni=real.example.com&type=ws&path=%2Fp&spoof=allowed.example.com&spoof_method=Wrong-Checksum#name")
	if err != nil {
		t.Fatal(err)
	}
	tls := out.Options.(*T.VLESSOutboundOptions).TLS
	if tls == nil || tls.ServerName != "real.example.com" || tls.Spoof != "allowed.example.com" || tls.SpoofMethod != "wrong-checksum" {
		t.Fatalf("tls options: %+v", tls)
	}

	out, err = TrojanSingbox("trojan://pass@1.2.3.4:443?security=tls&sni=real.example.com&spoofSni=allowed.example.com#name")
	if err != nil {
		t.Fatal(err)
	}
	if tls := out.Options.(*T.TrojanOutboundOptions).TLS; tls == nil || tls.Spoof != "allowed.example.com" || tls.SpoofMethod != "" {
		t.Fatalf("tls options: %+v", tls)
	}

	out, err = VlessSingbox("vless://uuid@1.2.3.4:443?security=reality&sni=z.com&fp=chrome&pbk=PUBKEY&sid=1bf7&type=tcp&spoof=allowed.example.com#name")
	if err != nil {
		t.Fatal(err)
	}
	if tls := out.Options.(*T.VLESSOutboundOptions).TLS; tls == nil || tls.Spoof != "" || tls.SpoofMethod != "" {
		t.Fatalf("reality got spoof: %+v", tls)
	}

	out, err = VlessSingbox("vless://uuid@1.2.3.4:443?security=tls&sni=real.example.com&type=ws&spoof_method=wrong-ack#name")
	if err != nil {
		t.Fatal(err)
	}
	if tls := out.Options.(*T.VLESSOutboundOptions).TLS; tls == nil || tls.Spoof != "" || tls.SpoofMethod != "" {
		t.Fatalf("a method without spoof must not be set (sing-box refuses it): %+v", tls)
	}
}
