using Test
using Statistics
using StableRNGs
using MLBan.Types
using MLBan.Config
using MLBan.TrainingBuffer
using MLBan.IsolationForest
using MLBan.HybridEngine
using MLBan.Storage
using MLBan.Daemon

@testset "Anti-Poisoning Defenses (P1–P11)" begin
    rng = StableRNG(202612)

    @testset "P1 & P2: Per-IP and Per-Subnet (/24 IPv4, /48 IPv6, IPv4-mapped) quotas" begin
        tb = BoundedTrainingBuffer(256, 8, 24)
        fv = gen_normal_fv(rng)

        # Single IP flooding 10,000 normal samples cannot exceed per_ip_cap
        for _ in 1:10_000
            offer!(tb, "203.0.113.5", fv)
        end
        st = buffer_stats(tb)
        @test st.size == 8
        @test st.distinct_ips == 1

        # 50 distinct IPs in same IPv4 /24 cannot exceed per_subnet_cap
        tb2 = BoundedTrainingBuffer(512, 8, 24)
        for i in 1:50
            for _ in 1:20
                offer!(tb2, "198.51.100.$i", fv)
            end
        end
        @test length(tb2) == 24
        @test subnet_key("198.51.100.1") == subnet_key("198.51.100.254")
        @test subnet_key("198.51.100.1") != subnet_key("198.51.101.1")

        # IPv4-mapped IPv6 shares the same /24 bucket as plain IPv4
        @test subnet_key("::ffff:198.51.100.10") == subnet_key("198.51.100.99")

        # IPv6 /48 bucket groups different /64s under the same customer /48
        @test subnet_key("2001:db8:abcd:1::1") == subnet_key("2001:db8:abcd:ffff::99")
        @test subnet_key("2001:db8:abcd:1::1") != subnet_key("2001:db8:abce:1::1")

        tb6 = BoundedTrainingBuffer(512, 4, 12)
        for i in 1:20
            for _ in 1:10
                offer!(tb6, "2001:db8:abcd:$(string(i; base=16))::1", fv)
            end
        end
        @test length(tb6) == 12
    end

    @testset "P3: Purge removes all prior samples of banned IP without corrupting others" begin
        tb = BoundedTrainingBuffer(128, 8, 64)
        for i in 1:10
            for _ in 1:5
                offer!(tb, "198.51.100.$i", gen_normal_fv(rng))
            end
        end
        @test length(tb) == 50
        removed = purge_ip!(tb, "198.51.100.3")
        @test removed == 5
        @test length(tb) == 45
        @test !("198.51.100.3" in tb.owners)
        @test purge_ip!(tb, "198.51.100.3") == 0

        # Remaining IPs still purge cleanly (verifies swap-remove slot index integrity)
        for i in (1, 2, 4, 5, 6, 7, 8, 9, 10)
            @test purge_ip!(tb, "198.51.100.$i") == 5
        end
        @test isempty(tb)
    end

    @testset "P4: Strict admission & flash-crowd exclusion + ban purge in HybridDetector" begin
        ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0)
        det = HybridDetector(ml_cfg; service=:http)
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:200])

        # Flash-crowd traffic must NOT enter normal_buf even if score is low
        before = normal_buffer_stats(det).size
        for i in 1:10
            evaluate_ip!(det, "198.51.10.$i", gen_normal_fv(rng), time(); flash_crowd=true)
        end
        @test normal_buffer_stats(det).size == before

        # Normal traffic enters, then banning the same IP purges its prior samples
        ip_bf = "203.0.113.50"
        for _ in 1:5
            evaluate_ip!(det, ip_bf, gen_normal_fv(rng), time(); flash_crowd=false)
        end
        @test normal_buffer_stats(det).size > 0
        dec_ban = evaluate_ip!(det, ip_bf, gen_attack_fv(rng), time(); flash_crowd=false)
        @test dec_ban.action === :ban
        @test !(ip_bf in det.normal_buf.owners)
    end

    @testset "P5: Robust quantile envelope resists injected extreme outliers" begin
        clean = [gen_normal_fv(rng) for _ in 1:300]
        m_clean = fit_isolation_forest(clean; service=:http, n_trees=64, sample_size=128, rng=StableRNG(1))

        # Inject 1 extreme outlier into 300 normal samples
        poisoned = copy(clean)
        poisoned[1] = (500.0f0, 400.0f0, 50.0f0, 1.0f0, 1.0f0, 1.0f0, 1.0f0, 10.0f0, 5000.0f0, 1.0f0, 1.0f0, 1.0f0, 1.0f0, 0.0f0, 1.0f0, 0.0f0)
        m_pois = fit_isolation_forest(poisoned; service=:http, n_trees=64, sample_size=128, rng=StableRNG(1))

        # Quantile envelope (99.5%) ignores the 1 extreme outlier
        @test m_pois.feature_maxs[1] < 5.0f0
        @test m_pois.feature_maxs[5] < 0.2f0
        @test anomaly_score(m_pois, gen_attack_fv(rng)) >= 0.90f0
    end

    @testset "P6 & P7: Drift guard & Canary guard reject poisoned retrain; --force overrides" begin
        ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 40, 60, 2.5f0, 3.0f0, 0.05f0)
        det = HybridDetector(ml_cfg; service=:http)
        clean = [gen_normal_fv(rng) for _ in 1:200]
        fit_cold_start!(det, clean)
        old_if = det.if_model

        # Construct a massively shifted / attack-like pool trying to replace normal
        poisoned_pool = [gen_attack_fv(rng) for _ in 1:300]
        m_rej = retrain_hybrid!(det, Tuple{FeatureVector,Int,Bool,Float64}[]; extra_normal=poisoned_pool)
        @test m_rej.mode === :rejected_poison_guard
        @test det.if_model === old_if
        @test det.poison_rejected_retrains == 1
        @test det.last_guard_reason != "ok"

        # Attack is still detected after rejected retrain
        @test evaluate_ip!(det, "203.0.113.99", gen_attack_fv(rng), time()).action === :ban

        # Admin force override accepts new baseline and refreshes anchor set
        shifted_benign = [
            (
                Float32(2.5 + 0.3 * rand(rng)), Float32(2.0 + 0.2 * rand(rng)), 1.2f0, 0.1f0,
                0.01f0, 0.0f0, 0.4f0, 1.8f0, 10.0f0, 0.05f0, 0.15f0, 0.0f0, 400.0f0, 0.5f0, 0.0f0, 8.0f0,
            ) for _ in 1:150
        ]
        m_force = retrain_hybrid!(det, Tuple{FeatureVector,Int,Bool,Float64}[]; extra_normal=shifted_benign, force=true)
        @test m_force.mode === :cold_start
        @test det.if_model !== old_if
        @test det.last_guard_reason == "forced_ok"
    end

    @testset "P8: Multi-cycle boiling-frog attack cannot blind the detector" begin
        ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 40, 60, 2.5f0, 3.0f0, 0.05f0)
        det = HybridDetector(ml_cfg; service=:http)
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:200])

        # 8 retrain cycles: legitimate users + attacker ramping up slowly across 30 IPs / 3 subnets
        for cycle in 1:8
            # Normal background traffic from diverse subnets
            for sub in 1:10
                for host in 1:4
                    evaluate_ip!(det, "198.51.$sub.$host", gen_normal_fv(rng), time())
                end
            end
            # Attacker tries gradual boiling-frog ramp-up
            ramp = Float32(cycle) * 0.12f0
            for sub in 1:3
                for host in 1:10
                    fv_frog = (
                        Float32(0.4 + 1.5 * ramp),
                        Float32(0.3 + 1.0 * ramp),
                        Float32(1.2 + 0.5 * ramp),
                        Float32(0.1 + 0.1 * ramp),
                        min(0.95f0, 0.05f0 + 0.12f0 * cycle),
                        0.0f0,
                        min(0.95f0, 0.4f0 + 0.07f0 * cycle),
                        Float32(1.8 + 0.3 * cycle),
                        Float32(10.0 + 10.0 * cycle),
                        min(0.9f0, 0.05f0 + 0.08f0 * cycle),
                        0.1f0,
                        min(1.0f0, 0.12f0 * cycle),
                        max(20.0f0, 1000.0f0 - 110.0f0 * cycle),
                        max(0.05f0, 0.6f0 - 0.06f0 * cycle),
                        0.0f0,
                        max(4.0f0, 8.0f0 - 0.4f0 * cycle),
                    )
                    evaluate_ip!(det, "203.0.$sub.$host", fv_frog, time())
                end
            end
            retrain_hybrid!(det, Tuple{FeatureVector,Int,Bool,Float64}[])
        end

        # After 8 boiling-frog cycles, real attacks MUST still be banned
        @test evaluate_ip!(det, "203.0.113.250", gen_attack_fv(rng), time()).action === :ban
    end

    @testset "P9: Legitimate gradual traffic evolution is accepted without false rejections" begin
        ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 40, 60, 2.5f0, 3.0f0, 0.05f0)
        det = HybridDetector(ml_cfg; service=:http)
        fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:200])

        # Slight natural growth in legitimate request rate (+20%)
        mild_shift = [
            (
                Float32(0.35 + 0.3 * rand(rng)),
                Float32(0.25 + 0.2 * rand(rng)),
                Float32(1.1 + 0.4 * rand(rng)),
                Float32(0.06 + 0.05 * rand(rng)),
                Float32(0.03 * rand(rng)),
                0.0f0,
                Float32(0.32 + 0.2 * rand(rng)),
                Float32(1.6 + 0.5 * rand(rng)),
                Float32(7.0 + 10.0 * rand(rng)),
                Float32(0.06 * rand(rng)),
                Float32(0.12 + 0.05 * rand(rng)),
                0.0f0,
                Float32(1000.0 + 700.0 * rand(rng)),
                Float32(0.6 + 0.4 * rand(rng)),
                0.0f0,
                Float32(7.5 + 1.0 * rand(rng)),
            ) for _ in 1:150
        ]
        m_ok = retrain_hybrid!(det, Tuple{FeatureVector,Int,Bool,Float64}[]; extra_normal=mild_shift)
        @test m_ok.mode === :cold_start
        @test det.poison_rejected_retrains == 0
        @test det.last_guard_reason == "ok"
    end

    @testset "P10: HMAC-SHA256 authenticated model persistence rejects tampering & legacy files" begin
        tmpdir = mktempdir()
        try
            mpath = joinpath(tmpdir, "hybrid_http.jls")
            ml_cfg = MLConfig(0.90f0, 10, 30, 32, 64, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0)
            det = HybridDetector(ml_cfg; service=:http)
            fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:60])
            save_engine(det, mpath)

            # Valid signed model loads cleanly and restores anchor_set
            det_ok = HybridDetector(ml_cfg; service=:http)
            @test load_engine!(det_ok, mpath)
            @test engine_mode(det_ok) === :cold_start
            @test !isempty(det_ok.anchor_set)

            # Tamper 1 byte in payload -> rejected BEFORE deserialize
            raw = read(mpath)
            raw[end] = xor(raw[end], UInt8(0xff))
            tampered_path = joinpath(tmpdir, "tampered.jls")
            write(tampered_path, raw)
            det_bad = HybridDetector(ml_cfg; service=:http)
            @test !load_engine!(det_bad, tampered_path)
            @test engine_mode(det_bad) === :warming_up

            # Legacy unsigned file -> rejected cleanly for re-warmup
            legacy_path = joinpath(tmpdir, "legacy.jls")
            write(legacy_path, b"not_a_signed_model_header_payload_1234567890")
            @test !load_engine!(det_bad, legacy_path)
        finally
            rm(tmpdir; recursive=true, force=true)
        end
    end

    @testset "P11: Feedback per-IP deduplication & attack canary query" begin
        store = open_store(":memory:")
        try
            # 1 IP spamming 20 FP feedback rows is capped by max_per_ip
            for i in 1:20
                record_feedback!(store, :http, "198.51.100.9", gen_fp_client_fv(rng), 0, "admin_unban"; now_ts=1000.0 + i)
            end
            rows_capped = fetch_feedback_rows(store, :http; max_per_ip=4, now_ts=1100.0)
            @test length(rows_capped) == 4
            rows_uncapped = fetch_feedback_rows(store, :http; max_per_ip=0, now_ts=1100.0)
            @test length(rows_uncapped) == 20

            # Attack canary includes confirmed bans and excludes IPs later marked FP
            d_atk = Decision(:http, "203.0.113.10", 2000.0, 0.95f0, NaN32, 0.95f0, 0.90f0, :ban, "err_4xx", gen_attack_fv(rng))
            d_fp  = Decision(:http, "198.51.100.9", 2001.0, 0.92f0, NaN32, 0.92f0, 0.90f0, :ban, "err_4xx", gen_fp_client_fv(rng))
            record_decision!(store, d_atk)
            record_decision!(store, d_fp)
            # Mark d_fp's IP as FP AFTER the ban decision
            record_feedback!(store, :http, "198.51.100.9", gen_fp_client_fv(rng), 0, "admin_unban"; now_ts=2010.0)

            canaries = fetch_attack_canary(store, :http; limit=50)
            @test length(canaries) == 1
            @test canaries[1] == d_atk.features
        finally
            close_store!(store)
        end
    end
end
