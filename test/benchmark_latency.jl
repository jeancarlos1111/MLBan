using Test
using Statistics
using StableRNGs
using MLBan.Types
using MLBan.Config
using MLBan.Features
using MLBan.IsolationForest
using MLBan.HybridEngine

@testset "Latency Benchmark (Median < 1.0 ms & Zero-Alloc iForest Score)" begin
    rng = StableRNG(99)
    cfg = default_config().services[:http]
    store = SlidingWindowStore(cfg.windows; service=:http)
    t0 = 1_700_000_000.0

    # Populate realistic window
    for i in 1:40
        e = LogEntry("203.0.113.5", t0 + i * 0.25, :GET, "/item/$(i % 5)", Int32(8), Int16(200), Int64(1500), 15.0f0, hash("Mozilla/5.0"), true)
        ingest!(store, e, 15)
    end

    # Fit hybrid engine (Isolation Forest + EvoTrees)
    normal_samples = [gen_normal_fv(rng) for _ in 1:150]
    fb_rows = Tuple{FeatureVector,Int,Bool,Float64}[]
    for _ in 1:30
        push!(fb_rows, (gen_normal_fv(rng), 0, true, 1.0))
        push!(fb_rows, (gen_attack_fv(rng), 1, false, 1.0))
    end

    ml_cfg = MLConfig(0.92f0, 15, 50, 128, 256, 0.01f0, 100, 60, 2.5f0, 3.0f0, 0.05f0)
    det = HybridDetector(ml_cfg)
    fit_cold_start!(det, normal_samples)
    retrain_hybrid!(det, fb_rows; extra_normal=normal_samples)
    @test engine_mode(det) === :hybrid

    fv_sample = extract_features(store, "203.0.113.5", t0 + 11.0)
    if_m = det.if_model

    # Warmup JIT
    for _ in 1:50
        anomaly_score(if_m, fv_sample)
        fv = extract_features(store, "203.0.113.5", t0 + 11.0)
        evaluate_ip!(det, "203.0.113.5", fv, t0 + 11.0)
    end

    # Deterministic allocation proxy inside a typed function (avoids @testset global boxing)
    _alloc_if(m::IsolationForestModel, x::FeatureVector) = @allocated anomaly_score(m, x)
    _alloc_if(if_m, fv_sample) # compile helper
    alloc_if = _alloc_if(if_m, fv_sample)
    @test alloc_if == 0

    # Measure median across 5 batches of 500 full extract + hybrid inference cycles
    batch_avgs = Float64[]
    n_batch = 500
    for _ in 1:5
        t_start = time_ns()
        for _ in 1:n_batch
            fv = extract_features(store, "203.0.113.5", t0 + 11.0)
            evaluate_ip!(det, "203.0.113.5", fv, t0 + 11.0)
        end
        push!(batch_avgs, ((time_ns() - t_start) / 1e6) / n_batch)
    end
    med_ms = median(batch_avgs)
    @info "MLBan latency benchmark" batches=5 iters_per_batch=n_batch median_ms=round(med_ms; digits=4) iforest_alloc_bytes=alloc_if
    @test med_ms < 1.0
end
