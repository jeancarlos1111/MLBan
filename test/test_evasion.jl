using Test
using Statistics
using StableRNGs
using MLBan.Types
using MLBan.Config
using MLBan.Features
using MLBan.SubnetAggregator
using MLBan.IsolationForest
using MLBan.HybridEngine
using MLBan.Actuator
using MLBan.Storage

@testset "Adversarial Evasion Resistance (A1–A8, B1–B4, CIDR & Anti-Oracle)" begin
    rng = StableRNG(202699)

    http_win = WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.2, 512)
    ssh_win  = WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.2, 256)
    http_ml  = MLConfig(0.90f0, 15, 30, 64, 128, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0)
    ssh_ml   = MLConfig(0.88f0, 5, 20, 64, 128, 0.01f0, 15, 60, 2.5f0, 5.0f0, 0.04f0)

    function make_disabled_ens(svc::Symbol)
        e = default_ensemble_config(svc)
        return EnsembleConfig(
            false, e.subspace_k, e.max_sup_suppression, e.robust_threshold, e.subnet_threshold,
            e.vote_threshold, e.vote_k, e.nat_guard_max_fails, 0, 0.0f0, 0.0f0,
            e.max_subnets, e.subnet_ban_cidr, e.subnet_ban_cidr_min_bad_ips,
            e.robust_tau, e.subnet_tau_ips, e.subnet_tau_events,
        )
    end

    function run_ev!(store, sub_tr, det, ev, min_reqs, early_bad)
        ip = ev.ip
        ts = ev.timestamp
        observe_subnet!(sub_tr, ip, ts, event_is_bad(ev), event_target_hash(ev))
        ingest!(store, ev, min_reqs; early_eval_bad_events=early_bad) || return nothing
        fv, rs = extract_all(store, ip, ts)
        fv === nothing && return nothing
        ss = subnet_signals(sub_tr, ip, ts)
        return evaluate_ip!(det, ip, fv, ts; robust=rs, subnet=ss)
    end

    @testset "A1: Ratio dilution (404 scan padded with 4x benign GET /) caught by RobustDetector" begin
        t0 = 1_700_000_000.0
        st = SlidingWindowStore(http_win; service=:http)
        tr = SubnetTracker(http_win.long_window_sec)
        det = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:150])

        banned = false
        hit_member = :allow
        ts = t0
        for i in 1:40
            # 1 real 404 probe on distinct path + 4 benign 200 GET / fillers with real Chrome UA
            ts += 0.5
            e_bad = LogEntry("203.0.113.10", ts, :GET, "/admin/probe_$i", Int32(0), Int16(404), Int64(512), 18.0f0, hash("Chrome/120"), true)
            d1 = run_ev!(st, tr, det, e_bad, http_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            if d1 !== nothing && d1.action === :ban
                banned = true
                hit_member = d1.member
                break
            end
            for _ in 1:4
                ts += 0.2
                e_ok = LogEntry("203.0.113.10", ts, :GET, "/", Int32(0), Int16(200), Int64(4096), 20.0f0, hash("Chrome/120"), true)
                d2 = run_ev!(st, tr, det, e_ok, http_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
                if d2 !== nothing && d2.action === :ban
                    banned = true
                    hit_member = d2.member
                    break
                end
            end
            banned && break
        end
        @test banned
        @test hit_member in (:robust, :vote, :hybrid)
    end

    @testset "A2: Under min_requests_to_score gate (10 bad HTTP reqs < 15) caught via early eval" begin
        t0 = 1_700_000_000.0
        st_off = SlidingWindowStore(http_win; service=:http)
        st_on  = SlidingWindowStore(http_win; service=:http)
        tr_on  = SubnetTracker(http_win.long_window_sec)
        det_on = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        fit_cold_start!(det_on, [gen_normal_fv(rng) for _ in 1:150])

        evals_off = 0
        banned_on = false
        for i in 1:10
            e = LogEntry("203.0.113.11", t0 + i * 0.1, :GET, "/exploit_$i", Int32(45), Int16(404), Int64(0), 5.0f0, UInt64(0), false)
            ingest!(st_off, e, http_ml.min_requests_to_score; early_eval_bad_events=0) && (evals_off += 1)
            d = run_ev!(st_on, tr_on, det_on, e, http_ml.min_requests_to_score, det_on.ens_cfg.early_eval_bad_events)
            d !== nothing && d.action === :ban && (banned_on = true)
        end
        @test evals_off == 0   # Baseline never even evaluated < 15 reqs
        @test banned_on        # Early-eval catches it cleanly
    end

    @testset "A3: Low-and-slow SSH spray (1 attempt / 80s over 15 min) caught via long_window_sec" begin
        t0 = 1_700_000_000.0
        st = SlidingWindowStore(ssh_win; service=:ssh)
        tr = SubnetTracker(ssh_win.long_window_sec)
        det = HybridDetector(ssh_ml; service=:ssh, ensemble=default_ensemble_config(:ssh))

        # Benign SSH baseline
        benign_ssh = [
            (0.05f0, 0.02f0, 1.0f0, 0.1f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 15000.0f0, 0.6f0, 0.0f0, 1.0f0)
            for _ in 1:100
        ]
        fit_cold_start!(det, benign_ssh)

        banned = false
        for i in 1:12
            e = SSHEvent("203.0.113.12", t0 + i * 75.0, :invalid_user, hash("user_$i"), true, false, Int32(40000 + i))
            d = run_ev!(st, tr, det, e, ssh_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            d !== nothing && d.action === :ban && (banned = true)
        end
        @test banned
    end

    @testset "A4: Distributed /24 SSH botnet (20 IPs x 3 attempts) caught by SubnetDetector; clean IP spared" begin
        t0 = 1_700_000_000.0
        st = SlidingWindowStore(ssh_win; service=:ssh)
        tr = SubnetTracker(ssh_win.long_window_sec)
        det = HybridDetector(ssh_ml; service=:ssh, ensemble=default_ensemble_config(:ssh))
        benign_ssh = [
            (0.05f0, 0.02f0, 1.0f0, 0.1f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 15000.0f0, 0.6f0, 0.0f0, 1.0f0)
            for _ in 1:100
        ]
        fit_cold_start!(det, benign_ssh)

        subnet_bans = 0
        for host in 1:20
            ip = "203.0.114.$host"
            for k in 1:3
                e = SSHEvent(ip, t0 + host * 2.0 + k * 0.5, :auth_fail, hash("u_$(host)_$k"), true, false, Int32(50000 + k))
                d = run_ev!(st, tr, det, e, ssh_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
                if d !== nothing && d.action === :ban
                    subnet_bans += 1
                end
            end
        end
        @test subnet_bans > 0

        # A completely clean IP in the EXACT same /24 must NOT be banned
        clean_banned = false
        for k in 1:6
            e_ok = SSHEvent("203.0.114.250", t0 + 60.0 + k * 5.0, :accepted, hash("legit_dev"), true, false, Int32(52000 + k))
            d_ok = run_ev!(st, tr, det, e_ok, ssh_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            d_ok !== nothing && d_ok.action === :ban && (clean_banned = true)
        end
        @test !clean_banned
    end

    @testset "A5: Office-NAT guard abuse (1 valid login + spraying 12 accounts) defeated" begin
        t0 = 1_700_000_000.0
        st = SlidingWindowStore(ssh_win; service=:ssh)
        tr = SubnetTracker(ssh_win.long_window_sec)
        det = HybridDetector(ssh_ml; service=:ssh, ensemble=default_ensemble_config(:ssh))
        benign_ssh = [
            (0.05f0, 0.02f0, 1.0f0, 0.1f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 15000.0f0, 0.6f0, 0.0f0, 1.0f0)
            for _ in 1:100
        ]
        fit_cold_start!(det, benign_ssh)

        banned = false
        ts = t0
        for i in 1:12
            # Interleave 2 accepted logins for every 1 failed attempt on a new account (keeps bad_ratio < 0.50!)
            for _ in 1:2
                ts += 1.0
                e_ok = SSHEvent("203.0.113.15", ts, :accepted, hash("stolen_acct"), true, false, Int32(41000 + i))
                run_ev!(st, tr, det, e_ok, ssh_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            end
            ts += 1.0
            e_bad = SSHEvent("203.0.113.15", ts, :auth_fail, hash("target_user_$i"), true, false, Int32(42000 + i))
            d = run_ev!(st, tr, det, e_bad, ssh_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            d !== nothing && d.action === :ban && (banned = true)
        end
        @test banned
    end

    @testset "A6: Bounded supervised veto prevents EvoTrees from erasing extreme IF + Robust signals" begin
        det = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        normal_train = [gen_normal_fv(rng) for _ in 1:200]
        fit_cold_start!(det, normal_train)

        # Train supervised model with FP + TP feedback
        store = open_store(":memory:")
        for _ in 1:25
            record_feedback!(store, :http, "198.51.100.200", gen_fp_client_fv(rng), 0, "admin_unban")
            record_feedback!(store, :http, "203.0.113.99", gen_attack_fv(rng), 1, "admin_ban")
        end
        retrain_hybrid!(det, fetch_feedback_rows(store, :http); extra_normal=normal_train)
        @test engine_mode(det) === :hybrid

        # Genuine FP client (no high robust counts) is STILL allowed
        d_fp = evaluate_ip!(det, "198.51.100.200", gen_fp_client_fv(rng), time(); robust=ZERO_ROBUST)
        @test d_fp.action === :allow

        # Attacker mimicking FP client's rate/bytes while adding extreme 5xx/slow anomaly (s_if ~ 1.0)
        # + heavy long-window 4xx counts: bounded veto keeps s_hybrid >= 0.78 -> banned via ensemble vote!
        fp_base = gen_fp_client_fv(rng)
        mimic_fv = (
            fp_base[1], fp_base[2], fp_base[3], fp_base[4],
            fp_base[5], 0.85f0, fp_base[7], fp_base[8],
            fp_base[9], fp_base[10], fp_base[11], fp_base[12],
            fp_base[13], fp_base[14], 0.85f0, fp_base[16],
        )
        rs_heavy = (28.0f0, 22.0f0, 5.0f0, 0.8f0, 10.0f0, 40.0f0, 0.5f0, 2.0f0)
        d_mimic = evaluate_ip!(det, "203.0.113.77", mimic_fv, time(); robust=rs_heavy)
        @test d_mimic.score_if >= 0.95f0
        @test d_mimic.action === :ban
        close_store!(store)
    end

    @testset "A7 & A8: Spoofed UA + human jitter & IF random subspaces" begin
        m_sub = fit_isolation_forest([gen_normal_fv(rng) for _ in 1:200]; service=:http, n_trees=64, sample_size=128, subspace_k=10, rng=StableRNG(7))
        @test anomaly_score(m_sub, gen_attack_fv(rng)) >= 0.90f0
        @test anomaly_score(m_sub, gen_normal_fv(rng)) < 0.70f0

        # Spoofed UA + irregular human-like IAT jitter on 404 scanner
        t0 = 1_700_000_000.0
        st = SlidingWindowStore(http_win; service=:http)
        tr = SubnetTracker(http_win.long_window_sec)
        det = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:150])

        banned = false
        ts = t0
        for i in 1:30
            ts += isodd(i) ? 0.15 : 2.3
            e = LogEntry("203.0.113.18", ts, :GET, "/wp-login-$i.php", Int32(0), Int16(404), Int64(1024), 25.0f0, hash("Mozilla/5.0 Chrome/120"), true)
            d = run_ev!(st, tr, det, e, http_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            d !== nothing && d.action === :ban && (banned = true)
        end
        @test banned
    end

    @testset "B1–B4: Benign traffic (diverse HTTP, NAT typo, clean CDN /24) produces zero FPs" begin
        t0 = 1_700_000_000.0
        # Clean CDN /24 with 30 distinct legitimate IPs -> 0 bans
        st = SlidingWindowStore(http_win; service=:http)
        tr = SubnetTracker(http_win.long_window_sec)
        det = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        # Warmup with realistic HTTP traffic through the same pipeline
        for round_i in 1:16
            for ip_i in 1:20
                e = LogEntry("198.51.199.$ip_i", t0 + round_i * 1.0, :GET, iseven(round_i) ? "/" : "/asset/1", Int32(0), Int16(200), Int64(4096), 25.0f0, hash("Chrome/120"), true)
                run_ev!(st, tr, det, e, http_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
            end
        end
        @test engine_mode(det) === :cold_start

        bans = 0
        for host in 1:30
            ts_u = t0 + 30.0
            for k in 1:16
                ts_u += 0.5 + 1.2 * rand(rng)
                e = LogEntry("198.51.200.$host", ts_u, :GET, "/asset/$(k % 4)", Int32(0), Int16(200), Int64(4096), 25.0f0, hash("Chrome/120"), true)
                d = run_ev!(st, tr, det, e, http_ml.min_requests_to_score, det.ens_cfg.early_eval_bad_events)
                d !== nothing && d.action === :ban && (bans += 1)
            end
        end
        @test bans == 0

        # SSH developer behind NAT with 1 mistyped password + 6 accepted logins -> 0 bans
        st_s = SlidingWindowStore(ssh_win; service=:ssh)
        tr_s = SubnetTracker(ssh_win.long_window_sec)
        det_s = HybridDetector(ssh_ml; service=:ssh, ensemble=default_ensemble_config(:ssh))
        benign_ssh = [
            (0.05f0, 0.02f0, 1.0f0, 0.1f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 15000.0f0, 0.6f0, 0.0f0, 1.0f0)
            for _ in 1:100
        ]
        fit_cold_start!(det_s, benign_ssh)

        ssh_fp = 0
        for k in 1:6
            e = SSHEvent("198.51.201.5", t0 + k * 5.0, :accepted, hash("dev"), true, false, Int32(51000 + k))
            d = run_ev!(st_s, tr_s, det_s, e, ssh_ml.min_requests_to_score, det_s.ens_cfg.early_eval_bad_events)
            d !== nothing && d.action === :ban && (ssh_fp += 1)
        end
        e_typo = SSHEvent("198.51.201.5", t0 + 40.0, :auth_fail, hash("dev"), true, false, Int32(51099))
        d_typo = run_ev!(st_s, tr_s, det_s, e_typo, ssh_ml.min_requests_to_score, det_s.ens_cfg.early_eval_bad_events)
        d_typo !== nothing && d_typo.action === :ban && (ssh_fp += 1)
        @test ssh_fp == 0
    end

    @testset "CIDR /24 ban escalation respects whitelist safety + anti-oracle threshold jitter" begin
        cmds = Vector{Vector{String}}()
        act_cfg = ActuatorConfig(:fail2ban, "mlban-ssh", 30, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8"), CIDRRange("10.0.0.5/32")], 3600.0)
        act = BanActuator(act_cfg; cmd_runner = args -> (push!(cmds, args); (true, "ok")))

        # Disjoint /24 escalates cleanly to CIDR ban
        dec1 = Decision(:ssh, "203.0.115.7", time(), 0.5f0, NaN32, 0.97f0, 0.90f0, :ban, "member=subnet", gen_attack_fv(rng), ZERO_ROBUST, :subnet)
        res1 = execute_ban!(act, dec1; subnet_cidr="203.0.115.0/24")
        @test res1.action === :ban
        @test res1.ip == "203.0.115.0/24"
        @test cmds[end] == ["fail2ban-client", "set", "mlban-ssh", "banip", "203.0.115.0/24"]

        # Overlapping whitelist (10.0.0.5 is inside 10.0.0.0/24) safely falls back to single IP ban
        dec2 = Decision(:ssh, "10.0.0.99", time(), 0.5f0, NaN32, 0.97f0, 0.90f0, :ban, "member=subnet", gen_attack_fv(rng), ZERO_ROBUST, :subnet)
        res2 = execute_ban!(act, dec2; subnet_cidr="10.0.0.0/24")
        @test res2.action === :ban
        @test res2.ip == "10.0.0.99"

        # Anti-oracle threshold jitter produces distinct thresholds across IPs within +/- threshold_jitter
        det = HybridDetector(http_ml; service=:http, ensemble=default_ensemble_config(:http))
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:100])
        thrs = [evaluate_ip!(det, "198.51.100.$i", gen_normal_fv(rng), time()).threshold_used for i in 1:20]
        @test length(unique(thrs)) > 1
        @test all(t -> abs(t - http_ml.ban_threshold) <= det.ens_cfg.threshold_jitter + 1f-5, thrs)
    end
end
