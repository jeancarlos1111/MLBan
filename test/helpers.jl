using Dates
using Random
using StableRNGs
using MLBan.Types

"""
Poll `cond()` every `interval` seconds up to `timeout`. Throws an explicit error
with `msg` on timeout instead of silently proceeding with stale state.
"""
function wait_until(
    cond::Function;
    timeout::Float64=5.0,
    interval::Float64=0.05,
    msg::AbstractString="condition timed out",
)
    deadline = time() + timeout
    while true
        cond() && return true
        if time() >= deadline
            error("wait_until failed after $(timeout)s: $(msg)")
        end
        sleep(interval)
    end
end

"""
Format a valid Nginx Combined + request_time access log line at UTC DateTime `dt`.
"""
function make_combined_line(
    ip::AbstractString,
    dt::DateTime;
    method::AbstractString="GET",
    target::AbstractString="/index.html",
    status::Int=200,
    bytes::Int=2048,
    referer::AbstractString="-",
    ua::AbstractString="Mozilla/5.0 (Linux) Chrome/120",
    rt::Union{Float64,Nothing}=0.020,
)::String
    ts_str = Dates.format(dt, "dd/uuu/yyyy:HH:MM:SS") * " +0000"
    base = """$(ip) - - [$(ts_str)] "$(method) $(target) HTTP/1.1" $(status) $(bytes) "$(referer)" "$(ua)" """
    return rt === nothing ? rstrip(base) : (base * string(round(rt; digits=3)))
end

function gen_normal_fv(rng::AbstractRNG)::FeatureVector
    return (
        Float32(0.2 + 0.3 * rand(rng)),     # req_rate_10s
        Float32(0.15 + 0.2 * rand(rng)),    # req_rate_60s
        Float32(1.0 + 0.4 * rand(rng)),     # burst_ratio
        Float32(0.05 + 0.05 * rand(rng)),   # ip_vs_global
        Float32(0.02 * rand(rng)),          # err_4xx_ratio
        0.0f0,                              # err_5xx_ratio
        Float32(0.3 + 0.2 * rand(rng)),     # unique_path_ratio
        Float32(1.5 + 0.5 * rand(rng)),     # path_entropy
        Float32(5.0 + 10.0 * rand(rng)),    # avg_query_length
        Float32(0.05 * rand(rng)),          # post_head_ratio
        Float32(0.1 + 0.05 * rand(rng)),    # ua_diversity
        0.0f0,                              # empty_ua_ratio
        Float32(1200.0 + 800.0 * rand(rng)),# iat_mean_ms
        Float32(0.6 + 0.4 * rand(rng)),     # iat_cv
        0.0f0,                              # slow_req_ratio
        Float32(7.5 + 1.0 * rand(rng)),     # bytes_per_req_log
    )
end

function gen_attack_fv(rng::AbstractRNG)::FeatureVector
    return (
        Float32(15.0 + 25.0 * rand(rng)),   # req_rate_10s
        Float32(8.0 + 15.0 * rand(rng)),    # req_rate_60s
        Float32(2.5 + 3.0 * rand(rng)),     # burst_ratio
        Float32(0.8 + 0.4 * rand(rng)),     # ip_vs_global
        Float32(0.75 + 0.25 * rand(rng)),   # err_4xx_ratio
        Float32(0.1 * rand(rng)),           # err_5xx_ratio
        Float32(0.95 + 0.05 * rand(rng)),   # unique_path_ratio
        Float32(4.5 + 1.0 * rand(rng)),     # path_entropy
        Float32(60.0 + 50.0 * rand(rng)),   # avg_query_length
        Float32(0.5 + 0.4 * rand(rng)),     # post_head_ratio
        Float32(0.05 * rand(rng)),          # ua_diversity
        Float32(0.8 + 0.2 * rand(rng)),     # empty_ua_ratio
        Float32(20.0 + 30.0 * rand(rng)),   # iat_mean_ms
        Float32(0.05 + 0.05 * rand(rng)),   # iat_cv
        Float32(0.4 + 0.5 * rand(rng)),     # slow_req_ratio
        Float32(2.0 + 1.0 * rand(rng)),     # bytes_per_req_log
    )
end

# Legitimate corporate NAT / API client that initially looks unusual to iForest (FP candidate)
function gen_fp_client_fv(rng::AbstractRNG)::FeatureVector
    return (
        Float32(4.5 + 0.5 * rand(rng)),
        Float32(4.0 + 0.5 * rand(rng)),
        Float32(1.1 + 0.1 * rand(rng)),
        Float32(0.35 + 0.05 * rand(rng)),
        0.0f0,
        0.0f0,
        Float32(0.10 + 0.02 * rand(rng)),
        Float32(0.8 + 0.1 * rand(rng)),
        Float32(25.0 + 3.0 * rand(rng)),
        Float32(0.9 + 0.05 * rand(rng)),
        Float32(0.02),
        0.0f0,
        Float32(220.0 + 20.0 * rand(rng)),
        Float32(0.2 + 0.05 * rand(rng)),
        0.0f0,
        Float32(8.5 + 0.2 * rand(rng)),
    )
end
