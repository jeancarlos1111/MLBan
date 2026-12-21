using Test
using MLBan
using MLBan.Types
using MLBan.Config
using MLBan.Tailer
using MLBan.Parser
using MLBan.Features
using MLBan.HybridEngine
using MLBan.Daemon

@testset "VPN (OpenVPN + WireGuard) Parsers & Behavior" begin
    @testset "JournalTailer kernel flag (-k)" begin
        cmd = build_journalctl_cmd(String[]; kernel=true, start_at_end=true)
        @test "-k" in cmd
        @test "-f" in cmd
        @test "short-iso" in cmd
        @test !("-u" in cmd)
    end

    @testset "OpenVPN Syslog & Native Parsing" begin
        l_ok = "2026-12-13T10:00:01Z vpn1 openvpn[401]: alice/198.51.100.10:51234 [alice] Peer Connection Initiated with [AF_INET]198.51.100.10:51234"
        ev_ok, ign_ok = parse_vpn_result(l_ok)
        @test !ign_ok && ev_ok isa VPNEvent
        @test ev_ok.engine === :openvpn && ev_ok.kind === :session_ok
        @test ev_ok.ip == "198.51.100.10" && ev_ok.src_port == Int32(51234)

        l_auth = "Dec 13 10:00:05 vpn1 ovpn-server[401]: 203.0.113.55:44100 AUTH-PAM: BACKGROUND: user 'admin' failed to authenticate"
        ev_a, ign_a = parse_vpn_result(l_auth; ref_year=2026)
        @test !ign_a && ev_a isa VPNEvent
        @test ev_a.engine === :openvpn && ev_a.kind === :auth_fail && ev_a.has_peer
        @test ev_a.ip == "203.0.113.55" && ev_a.src_port == Int32(44100)

        l_mac = "2026-12-13 10:00:10 203.0.113.56:39001 Authenticate/Decrypt packet error: packet HMAC authentication failed"
        ev_m, ign_m = parse_vpn_result(l_mac)
        @test !ign_m && ev_m isa VPNEvent
        @test ev_m.engine === :openvpn && ev_m.kind === :mac_tls_fail
        @test ev_m.ip == "203.0.113.56"

        l_to = "Sun Dec 13 10:01:00 2026 203.0.113.57:40000 TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)"
        ev_t, ign_t = parse_vpn_result(l_to)
        @test !ign_t && ev_t isa VPNEvent
        @test ev_t.kind === :handshake_timeout && ev_t.ip == "203.0.113.57"

        l_v6 = "2026-12-13T10:01:05Z vpn1 openvpn[401]: [AF_INET6]2001:db8::9:55111 TLS Auth Error: Auth Username/Password verification failed for peer"
        ev_v6, _ = parse_vpn_result(l_v6)
        @test ev_v6 isa VPNEvent && ev_v6.kind === :auth_fail
    end

    @testset "WireGuard Kernel Syslog & dmesg Parsing" begin
        l_wg_hs = "2026-12-13T10:02:01Z vpn1 kernel: [12345.678] wireguard: wg0: Invalid handshake initiation from 203.0.113.70:51820"
        ev_hs, ign_hs = parse_vpn_result(l_wg_hs)
        @test !ign_hs && ev_hs isa VPNEvent
        @test ev_hs.engine === :wireguard && ev_hs.kind === :handshake_fail
        @test ev_hs.ip == "203.0.113.70" && ev_hs.src_port == Int32(51820)

        l_wg_mac = "Dec 13 10:02:02 vpn1 kernel: wireguard: wg0: Packet has invalid MAC1 from 203.0.113.71:51821"
        ev_mac, _ = parse_vpn_result(l_wg_mac; ref_year=2026)
        @test ev_mac isa VPNEvent && ev_mac.engine === :wireguard && ev_mac.kind === :mac_tls_fail
        @test ev_mac.ip == "203.0.113.71"

        l_wg_ok = "2026-12-13T10:02:05Z vpn1 kernel: wireguard: wg0: Receiving handshake initiation from peer 4 (198.51.100.22:51820)"
        ev_w_ok, _ = parse_vpn_result(l_wg_ok)
        @test ev_w_ok isa VPNEvent && ev_w_ok.kind === :session_ok && ev_w_ok.has_peer
        @test ev_w_ok.ip == "198.51.100.22"

        l_wg_src = "[99912.123456] wireguard: wg0: Packet has unallowed src IP (10.9.9.9) from peer 7 (203.0.113.72:51822)"
        ev_src, _ = parse_vpn_result(l_wg_src)
        @test ev_src isa VPNEvent && ev_src.kind === :proto_anomaly && ev_src.ip == "203.0.113.72"

        l_wg_to = "2026-12-13T10:02:20Z vpn1 kernel: wireguard: wg0: Handshake for peer 9 (203.0.113.73:51823) did not complete after 5 seconds, retrying"
        ev_w_to, _ = parse_vpn_result(l_wg_to)
        @test ev_w_to isa VPNEvent && ev_w_to.kind === :handshake_timeout && ev_w_to.ip == "203.0.113.73"

        # Benign unrelated kernel line must be ignored, not counted as parse error
        ev_ign, is_ign = parse_vpn_result("2026-12-13T10:02:25Z vpn1 kernel: usb 1-1: new high-speed USB device")
        @test ev_ign === nothing && is_ign
    end

    @testset "VPN Pipeline End-to-End Detection & Roaming/NAT Guard" begin
        base_sc = default_service_config(:vpn; enabled=true)
        ml_cfg = MLConfig(0.88f0, 5, 20, 64, 128, 0.01f0, 12, 60, 2.5f0, 5.0f0, 0.04f0)
        win_cfg = WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.05, 256)
        sc = ServiceConfig(:vpn, true, String[], String[], String[], :syslog_vpn, 100, true, win_cfg, ml_cfg, base_sc.actuator)
        cfg = MLBanConfig(Dict(:vpn => sc), DaemonConfig("/tmp/mlban_vpn_test.sock", ":memory:", "/tmp/mlban_vpn_models", 30.0))
        d = MLBanDaemon(cfg)

        # Warmup with legitimate OpenVPN + WireGuard sessions
        t0 = 1_765_000_000.0
        for i in 1:14
            ip = "198.51.100.$(i)"
            for k in 1:6
                ts = Dates.format(Dates.unix2datetime(t0 + k * 4.0), "yyyy-mm-ddTHH:MM:SS") * "Z"
                line = iseven(i) ?
                    "$(ts) vpn1 kernel: wireguard: wg0: Receiving handshake initiation from peer $(i) ($(ip):51820)" :
                    "$(ts) vpn1 openvpn[100]: user$(i)/$(ip):$(50000 + k) Peer Connection Initiated with [AF_INET]$(ip):$(50000 + k)"
                process_log_line!(d, :vpn, line)
            end
        end
        @test engine_mode(d.pipelines[:vpn].engine) === :cold_start
        @test d.pipelines[:vpn].actuator.total_dry_bans == 0

        # WireGuard MAC1 / invalid handshake probe flood -> must be detected & banned
        atk_wg = "203.0.113.80"
        banned_wg = false
        for k in 1:10
            ts = Dates.format(Dates.unix2datetime(t0 + 60.0 + k * 0.5), "yyyy-mm-ddTHH:MM:SS") * "Z"
            dec = process_log_line!(d, :vpn, "$(ts) vpn1 kernel: wireguard: wg0: Packet has invalid MAC1 from $(atk_wg):$(40000 + k)")
            if dec !== nothing && dec.action === :dry_ban
                banned_wg = true
            end
        end
        @test banned_wg

        # OpenVPN credential spraying -> must be detected & banned
        atk_ovpn = "203.0.113.81"
        banned_ovpn = false
        users = ["root", "admin", "vpn", "devops", "finance", "ceo", "test", "backup"]
        for (k, u) in enumerate(users)
            ts = Dates.format(Dates.unix2datetime(t0 + 80.0 + k * 2.0), "yyyy-mm-ddTHH:MM:SS") * "Z"
            dec = process_log_line!(d, :vpn, "$(ts) vpn1 openvpn[100]: $(atk_ovpn):$(42000 + k) AUTH-PAM: BACKGROUND: user '$(u)' failed to authenticate")
            if dec !== nothing && dec.action === :dry_ban
                banned_ovpn = true
            end
        end
        @test banned_ovpn

        # Legitimate roaming VPN client with established sessions + 1 transient timeout -> must NOT be banned
        roam_ip = "198.51.100.99"
        roam_banned = false
        for k in 1:8
            ts = Dates.format(Dates.unix2datetime(t0 + 100.0 + k * 5.0), "yyyy-mm-ddTHH:MM:SS") * "Z"
            line = k == 4 ?
                "$(ts) vpn1 kernel: wireguard: wg0: Handshake for peer 99 ($(roam_ip):51820) did not complete after 5 seconds, retrying" :
                "$(ts) vpn1 kernel: wireguard: wg0: Receiving handshake initiation from peer 99 ($(roam_ip):51820)"
            dec = process_log_line!(d, :vpn, line)
            if dec !== nothing && dec.action in (:ban, :dry_ban)
                roam_banned = true
            end
        end
        @test !roam_banned

        Storage.close_store!(d.storage)
    end
end
