module Metrics

using Logging
using Prometheus
using Sockets
using ..Config: MetricsConfig

export ServiceMetricsHandles, MetricsCollector,
       register_service_metrics!, inc_metric!, record_eval_metric!, record_member_ban!,
       record_retrain_metric!, record_unban_metric!, record_backend_metric!,
       record_intel_hit!, record_alert_metric!, record_cluster_metric!,
       record_audit_metric!, update_plugins_gauge!, record_rest_metric!,
       update_intel_entries!, update_system_gauges!, update_service_gauges!,
       render_metrics, write_textfile_atomic,
       start_metrics_server!, stop_metrics_server!

@inline inc_metric!(c::Prometheus.Counter) = Prometheus.inc(c)

const EVAL_DURATION_BUCKETS = Float64[5e-5, 1e-4, 2.5e-4, 5e-4, 1e-3, 2.5e-3, 5e-3, 1e-2, 5e-2]
const SCORE_BUCKETS = Float64[0.1, 0.25, 0.5, 0.65, 0.75, 0.85, 0.90, 0.95, 0.99]
const RETRAIN_DURATION_BUCKETS = Float64[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0]

"""
Pre-resolved per-service Prometheus metric handles so hot-path logging/evaluation
never allocates label tuples or performs dictionary lookups.
"""
struct ServiceMetricsHandles
    lines_processed::Prometheus.Counter
    lines_ignored::Prometheus.Counter
    parse_errors::Prometheus.Counter
    active_ips::Prometheus.Gauge
    tracked_subnets::Prometheus.Gauge
    eval_allow::Prometheus.Counter
    eval_ban::Prometheus.Counter
    eval_dry_ban::Prometheus.Counter
    eval_circuit_break::Prometheus.Counter
    eval_whitelisted::Prometheus.Counter
    eval_immune::Prometheus.Counter
    eval_cooldown::Prometheus.Counter
    eval_duration::Prometheus.Histogram
    anomaly_score::Prometheus.Histogram
    ban_hybrid::Prometheus.Counter
    ban_sequence::Prometheus.Counter
    ban_robust::Prometheus.Counter
    ban_subnet::Prometheus.Counter
    ban_vote::Prometheus.Counter
    ban_intel::Prometheus.Counter
    ban_geoip::Prometheus.Counter
    ban_cluster::Prometheus.Counter
    ban_manual::Prometheus.Counter
    engine_mode::Prometheus.Gauge
    hybrid_alpha::Prometheus.Gauge
    warmup_outliers_rejected::Prometheus.Counter
    normal_buf_samples::Prometheus.Gauge
    normal_buf_ips::Prometheus.Gauge
    normal_buf_subnets::Prometheus.Gauge
    normal_buf_max_share::Prometheus.Gauge
    retrain_accepted::Prometheus.Counter
    retrain_rejected::Prometheus.Counter
    retrain_forced::Prometheus.Counter
    retrain_error::Prometheus.Counter
    retrain_duration::Prometheus.Histogram
    feedback_tp::Prometheus.Gauge
    feedback_fp::Prometheus.Gauge
    active_bans::Prometheus.Gauge
    unban_admin::Prometheus.Counter
    unban_hook::Prometheus.Counter
    unban_crowdsec::Prometheus.Counter
    unban_expired::Prometheus.Counter
    f2b_errors::Prometheus.Counter
    crowdsec_ban::Prometheus.Counter
    crowdsec_captcha::Prometheus.Counter
    crowdsec_errors::Prometheus.Counter
end

mutable struct MetricsCollector
    cfg::MetricsConfig
    registry::Prometheus.CollectorRegistry
    # Global / host gauges
    up::Prometheus.Gauge
    uptime_seconds::Prometheus.Gauge
    sys_total_mem_bytes::Prometheus.Gauge
    sys_free_mem_bytes::Prometheus.Gauge
    sys_cpu_threads_host::Prometheus.Gauge
    sys_cpu_threads_julia::Prometheus.Gauge
    sys_loadavg_1m::Prometheus.Gauge
    sqlite_size_bytes::Prometheus.Gauge
    # Metric families
    f_lines_processed::Prometheus.Family
    f_lines_ignored::Prometheus.Family
    f_parse_errors::Prometheus.Family
    f_active_ips::Prometheus.Family
    f_tracked_subnets::Prometheus.Family
    f_evaluations::Prometheus.Family
    f_eval_duration::Prometheus.Family
    f_anomaly_score::Prometheus.Family
    f_ensemble_bans::Prometheus.Family
    f_engine_mode::Prometheus.Family
    f_hybrid_alpha::Prometheus.Family
    f_warmup_rejected::Prometheus.Family
    f_buf_samples::Prometheus.Family
    f_buf_ips::Prometheus.Family
    f_buf_subnets::Prometheus.Family
    f_buf_max_share::Prometheus.Family
    f_retrains::Prometheus.Family
    f_retrain_duration::Prometheus.Family
    f_feedback::Prometheus.Family
    f_active_bans::Prometheus.Family
    f_unbans::Prometheus.Family
    f_f2b_errors::Prometheus.Family
    f_cs_decisions::Prometheus.Family
    f_cs_errors::Prometheus.Family
    f_intel_entries::Prometheus.Family
    f_intel_hits::Prometheus.Family
    f_alerts::Prometheus.Family
    f_cluster_events::Prometheus.Family
    audit_entries::Prometheus.Counter
    plugins_loaded::Prometheus.Gauge
    f_rest_requests::Prometheus.Family
    # Per-service handles
    services::Dict{Symbol,ServiceMetricsHandles}
    # Embedded lightweight HTTP server
    server::Union{Sockets.TCPServer,Nothing}
    bound_port::Int
    running::Ref{Bool}
    task::Union{Task,Nothing}
    scrape_lock::ReentrantLock
end

function MetricsCollector(cfg::MetricsConfig)
    reg = Prometheus.CollectorRegistry()

    if cfg.collect_process
        try
            Prometheus.ProcessCollector(; registry=reg)
        catch e
            @debug "ProcessCollector unavailable on this platform" exception=e
        end
    end
    if cfg.collect_gc
        try
            Prometheus.GCCollector(; registry=reg)
        catch e
            @debug "GCCollector unavailable" exception=e
        end
    end

    up = Prometheus.Gauge("mlban_up", "Whether the MLBan daemon is running (1 = up)"; registry=reg)
    Prometheus.set(up, 1)
    uptime = Prometheus.Gauge("mlban_uptime_seconds", "MLBan daemon uptime in seconds"; registry=reg)
    sys_tot = Prometheus.Gauge("mlban_sys_total_memory_bytes", "Total host system RAM in bytes"; registry=reg)
    sys_free = Prometheus.Gauge("mlban_sys_free_memory_bytes", "Free host system RAM in bytes"; registry=reg)
    f_threads = Prometheus.Family{Prometheus.Gauge}("mlban_sys_cpu_threads", "Available CPU threads (host vs julia)", (:scope,); registry=reg)
    t_host = Prometheus.labels(f_threads, (scope="host",))
    t_julia = Prometheus.labels(f_threads, (scope="julia",))
    Prometheus.set(t_host, Sys.CPU_THREADS)
    Prometheus.set(t_julia, Threads.nthreads())
    load1 = Prometheus.Gauge("mlban_sys_loadavg_1m", "Host 1-minute load average (/proc/loadavg)"; registry=reg)
    db_bytes = Prometheus.Gauge("mlban_sqlite_size_bytes", "Total size in bytes of MLBan SQLite DB + WAL/SHM"; registry=reg)

    f_lines_processed = Prometheus.Family{Prometheus.Counter}("mlban_lines_processed_total", "Valid log lines processed per service", (:service,); registry=reg)
    f_lines_ignored   = Prometheus.Family{Prometheus.Counter}("mlban_lines_ignored_total", "Benign/noise log lines ignored per service", (:service,); registry=reg)
    f_parse_errors    = Prometheus.Family{Prometheus.Counter}("mlban_parse_errors_total", "Malformed log lines failing parser", (:service,); registry=reg)
    f_active_ips      = Prometheus.Family{Prometheus.Gauge}("mlban_active_ips", "Active IP sliding windows in memory", (:service,); registry=reg)
    f_tracked_subnets = Prometheus.Family{Prometheus.Gauge}("mlban_tracked_subnets", "Tracked /24 or /48 subnets in SubnetAggregator", (:service,); registry=reg)

    f_evaluations     = Prometheus.Family{Prometheus.Counter}("mlban_evaluations_total", "ML evaluations grouped by service and final action", (:service, :action); registry=reg)
    f_eval_duration   = Prometheus.Family{Prometheus.Histogram}("mlban_evaluation_duration_seconds", "Feature extraction + ensemble inference latency in seconds", (:service,); buckets=EVAL_DURATION_BUCKETS, registry=reg)
    f_anomaly_score   = Prometheus.Family{Prometheus.Histogram}("mlban_anomaly_score", "Distribution of final ensemble anomaly scores", (:service,); buckets=SCORE_BUCKETS, registry=reg)
    f_ensemble_bans   = Prometheus.Family{Prometheus.Counter}("mlban_ensemble_bans_total", "Bans triggered by ensemble member", (:service, :member); registry=reg)
    f_engine_mode     = Prometheus.Family{Prometheus.Gauge}("mlban_engine_mode", "Engine mode (0=warming_up, 1=cold_start, 2=hybrid)", (:service,); registry=reg)
    f_hybrid_alpha    = Prometheus.Family{Prometheus.Gauge}("mlban_hybrid_alpha", "Supervised fusion weight alpha", (:service,); registry=reg)

    f_warmup_rejected = Prometheus.Family{Prometheus.Counter}("mlban_warmup_outliers_rejected_total", "Obvious attack vectors rejected during warmup", (:service,); registry=reg)
    f_buf_samples     = Prometheus.Family{Prometheus.Gauge}("mlban_normal_buffer_samples", "Samples currently held in anti-poisoning normal buffer", (:service,); registry=reg)
    f_buf_ips         = Prometheus.Family{Prometheus.Gauge}("mlban_normal_buffer_distinct_ips", "Distinct IPs in anti-poisoning normal buffer", (:service,); registry=reg)
    f_buf_subnets     = Prometheus.Family{Prometheus.Gauge}("mlban_normal_buffer_distinct_subnets", "Distinct subnets in anti-poisoning normal buffer", (:service,); registry=reg)
    f_buf_max_share   = Prometheus.Family{Prometheus.Gauge}("mlban_normal_buffer_max_ip_share", "Maximum single-IP share in normal buffer", (:service,); registry=reg)

    f_retrains        = Prometheus.Family{Prometheus.Counter}("mlban_retrains_total", "Retrain outcomes per service", (:service, :result); registry=reg)
    f_retrain_dur     = Prometheus.Family{Prometheus.Histogram}("mlban_retrain_duration_seconds", "Duration of hybrid retraining in seconds", (:service,); buckets=RETRAIN_DURATION_BUCKETS, registry=reg)
    f_feedback        = Prometheus.Family{Prometheus.Gauge}("mlban_feedback_samples", "Stored feedback counts (tp / fp) in SQLite", (:service, :label); registry=reg)

    f_active_bans     = Prometheus.Family{Prometheus.Gauge}("mlban_active_bans", "Currently active IP/CIDR bans in BanActuator", (:service,); registry=reg)
    f_unbans          = Prometheus.Family{Prometheus.Counter}("mlban_unbans_total", "Unban events by source (admin, fail2ban_hook, crowdsec_sync, expired_ignored)", (:service, :source); registry=reg)
    f_f2b_errors      = Prometheus.Family{Prometheus.Counter}("mlban_fail2ban_errors_total", "Errors returned by fail2ban-client", (:service,); registry=reg)
    f_cs_decisions    = Prometheus.Family{Prometheus.Counter}("mlban_crowdsec_decisions_total", "Decisions pushed to CrowdSec LAPI grouped by service and remediation type", (:service, :type); registry=reg)
    f_cs_errors       = Prometheus.Family{Prometheus.Counter}("mlban_crowdsec_errors_total", "Errors returned when pushing or querying CrowdSec LAPI", (:service,); registry=reg)
    f_intel_entries   = Prometheus.Family{Prometheus.Gauge}("mlban_intel_entries", "Number of IP/CIDR entries loaded per Threat Intel feed", (:feed,); registry=reg)
    f_intel_hits      = Prometheus.Family{Prometheus.Counter}("mlban_intel_hits_total", "GeoIP and Threat Intel policy hits", (:service, :policy); registry=reg)
    f_alerts          = Prometheus.Family{Prometheus.Counter}("mlban_alerts_total", "Alerts processed by channel and status", (:channel, :status); registry=reg)
    f_cluster_events  = Prometheus.Family{Prometheus.Counter}("mlban_cluster_events_total", "Multi-host cluster sync and policy application counters", (:kind, :status); registry=reg)
    audit_entries     = Prometheus.Counter("mlban_audit_entries_total", "Total tamper-evident enterprise audit records appended"; registry=reg)
    plugins_loaded    = Prometheus.Gauge("mlban_plugins_loaded", "Number of community plugins currently loaded"; registry=reg)
    f_rest_requests   = Prometheus.Family{Prometheus.Counter}("mlban_rest_requests_total", "REST API v1 requests grouped by HTTP status code", (:status,); registry=reg)

    return MetricsCollector(
        cfg, reg,
        up, uptime, sys_tot, sys_free, t_host, t_julia, load1, db_bytes,
        f_lines_processed, f_lines_ignored, f_parse_errors, f_active_ips, f_tracked_subnets,
        f_evaluations, f_eval_duration, f_anomaly_score, f_ensemble_bans, f_engine_mode, f_hybrid_alpha,
        f_warmup_rejected, f_buf_samples, f_buf_ips, f_buf_subnets, f_buf_max_share,
        f_retrains, f_retrain_dur, f_feedback, f_active_bans, f_unbans, f_f2b_errors,
        f_cs_decisions, f_cs_errors,
        f_intel_entries, f_intel_hits, f_alerts, f_cluster_events,
        audit_entries, plugins_loaded, f_rest_requests,
        Dict{Symbol,ServiceMetricsHandles}(),
        nothing, 0, Ref(false), nothing, ReentrantLock(),
    )
end

function register_service_metrics!(mc::MetricsCollector, service::Symbol)::ServiceMetricsHandles
    s = String(service)
    h = ServiceMetricsHandles(
        Prometheus.labels(mc.f_lines_processed, (service=s,)),
        Prometheus.labels(mc.f_lines_ignored, (service=s,)),
        Prometheus.labels(mc.f_parse_errors, (service=s,)),
        Prometheus.labels(mc.f_active_ips, (service=s,)),
        Prometheus.labels(mc.f_tracked_subnets, (service=s,)),
        Prometheus.labels(mc.f_evaluations, (service=s, action="allow")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="ban")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="dry_ban")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="circuit_break")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="whitelisted")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="immune")),
        Prometheus.labels(mc.f_evaluations, (service=s, action="cooldown")),
        Prometheus.labels(mc.f_eval_duration, (service=s,)),
        Prometheus.labels(mc.f_anomaly_score, (service=s,)),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="hybrid")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="sequence")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="robust")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="subnet")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="vote")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="intel")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="geoip")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="cluster")),
        Prometheus.labels(mc.f_ensemble_bans, (service=s, member="manual")),
        Prometheus.labels(mc.f_engine_mode, (service=s,)),
        Prometheus.labels(mc.f_hybrid_alpha, (service=s,)),
        Prometheus.labels(mc.f_warmup_rejected, (service=s,)),
        Prometheus.labels(mc.f_buf_samples, (service=s,)),
        Prometheus.labels(mc.f_buf_ips, (service=s,)),
        Prometheus.labels(mc.f_buf_subnets, (service=s,)),
        Prometheus.labels(mc.f_buf_max_share, (service=s,)),
        Prometheus.labels(mc.f_retrains, (service=s, result="accepted")),
        Prometheus.labels(mc.f_retrains, (service=s, result="rejected_poison_guard")),
        Prometheus.labels(mc.f_retrains, (service=s, result="forced")),
        Prometheus.labels(mc.f_retrains, (service=s, result="error")),
        Prometheus.labels(mc.f_retrain_duration, (service=s,)),
        Prometheus.labels(mc.f_feedback, (service=s, label="tp")),
        Prometheus.labels(mc.f_feedback, (service=s, label="fp")),
        Prometheus.labels(mc.f_active_bans, (service=s,)),
        Prometheus.labels(mc.f_unbans, (service=s, source="admin")),
        Prometheus.labels(mc.f_unbans, (service=s, source="fail2ban_hook")),
        Prometheus.labels(mc.f_unbans, (service=s, source="crowdsec_sync")),
        Prometheus.labels(mc.f_unbans, (service=s, source="expired_ignored")),
        Prometheus.labels(mc.f_f2b_errors, (service=s,)),
        Prometheus.labels(mc.f_cs_decisions, (service=s, type="ban")),
        Prometheus.labels(mc.f_cs_decisions, (service=s, type="captcha")),
        Prometheus.labels(mc.f_cs_errors, (service=s,)),
    )
    mc.services[service] = h
    return h
end

@inline function record_eval_metric!(h::ServiceMetricsHandles, action::Symbol, duration_sec::Float64, score_final::Float32)
    Prometheus.observe(h.eval_duration, duration_sec)
    isfinite(score_final) && Prometheus.observe(h.anomaly_score, Float64(score_final))
    if action === :allow
        Prometheus.inc(h.eval_allow)
    elseif action === :ban
        Prometheus.inc(h.eval_ban)
    elseif action === :dry_ban
        Prometheus.inc(h.eval_dry_ban)
    elseif action === :circuit_break
        Prometheus.inc(h.eval_circuit_break)
    elseif action === :whitelisted
        Prometheus.inc(h.eval_whitelisted)
    elseif action === :immune
        Prometheus.inc(h.eval_immune)
    elseif action === :cooldown
        Prometheus.inc(h.eval_cooldown)
    end
    return nothing
end

@inline function record_member_ban!(h::ServiceMetricsHandles, member::Symbol)
    if member === :hybrid
        Prometheus.inc(h.ban_hybrid)
    elseif member === :sequence
        Prometheus.inc(h.ban_sequence)
    elseif member === :robust
        Prometheus.inc(h.ban_robust)
    elseif member === :subnet
        Prometheus.inc(h.ban_subnet)
    elseif member === :vote
        Prometheus.inc(h.ban_vote)
    elseif member === :intel
        Prometheus.inc(h.ban_intel)
    elseif member === :geoip
        Prometheus.inc(h.ban_geoip)
    elseif member === :cluster
        Prometheus.inc(h.ban_cluster)
    elseif member === :manual
        Prometheus.inc(h.ban_manual)
    end
    return nothing
end

function record_cluster_metric!(mc::MetricsCollector, kind::Symbol, status::Symbol)
    Prometheus.inc(Prometheus.labels(mc.f_cluster_events, (kind=String(kind), status=String(status))))
    return nothing
end

@inline record_audit_metric!(mc::MetricsCollector) = Prometheus.inc(mc.audit_entries)

@inline update_plugins_gauge!(mc::MetricsCollector, count::Int) = Prometheus.set(mc.plugins_loaded, count)

function record_rest_metric!(mc::MetricsCollector, status_code::Int)
    Prometheus.inc(Prometheus.labels(mc.f_rest_requests, (status=string(status_code),)))
    return nothing
end

function record_intel_hit!(mc::MetricsCollector, service::Symbol, policy::Symbol)
    Prometheus.inc(Prometheus.labels(mc.f_intel_hits, (service=String(service), policy=String(policy))))
    return nothing
end

function record_alert_metric!(mc::MetricsCollector, channel::Symbol, status::Symbol)
    Prometheus.inc(Prometheus.labels(mc.f_alerts, (channel=String(channel), status=String(status))))
    return nothing
end

function update_intel_entries!(mc::MetricsCollector, counts::AbstractDict{String,Int})
    for (feed, n) in counts
        Prometheus.set(Prometheus.labels(mc.f_intel_entries, (feed=feed,)), n)
    end
    return nothing
end

@inline function record_retrain_metric!(h::ServiceMetricsHandles, result::Symbol, duration_sec::Float64)
    duration_sec >= 0.0 && Prometheus.observe(h.retrain_duration, duration_sec)
    if result === :accepted
        Prometheus.inc(h.retrain_accepted)
    elseif result === :rejected_poison_guard
        Prometheus.inc(h.retrain_rejected)
    elseif result === :forced
        Prometheus.inc(h.retrain_forced)
    else
        Prometheus.inc(h.retrain_error)
    end
    return nothing
end

@inline function record_unban_metric!(h::ServiceMetricsHandles, source::Symbol)
    if source === :admin
        Prometheus.inc(h.unban_admin)
    elseif source === :fail2ban_hook
        Prometheus.inc(h.unban_hook)
    elseif source === :crowdsec_sync
        Prometheus.inc(h.unban_crowdsec)
    elseif source === :expired_ignored
        Prometheus.inc(h.unban_expired)
    end
    return nothing
end

@inline function record_backend_metric!(h::ServiceMetricsHandles, ev::Symbol)
    if ev === :fail2ban_error
        Prometheus.inc(h.f2b_errors)
    elseif ev === :crowdsec_ban
        Prometheus.inc(h.crowdsec_ban)
    elseif ev === :crowdsec_captcha
        Prometheus.inc(h.crowdsec_captcha)
    elseif ev === :crowdsec_error
        Prometheus.inc(h.crowdsec_errors)
    end
    return nothing
end

function _read_loadavg_1m()::Float64
    isfile("/proc/loadavg") || return 0.0
    try
        txt = read("/proc/loadavg", String)
        parts = split(strip(txt))
        return isempty(parts) ? 0.0 : something(tryparse(Float64, parts[1]), 0.0)
    catch
        return 0.0
    end
end

function _sqlite_total_bytes(db_path::AbstractString)::Float64
    (isempty(db_path) || db_path == ":memory:") && return 0.0
    total = 0.0
    for suffix in ("", "-wal", "-shm")
        p = db_path * suffix
        if isfile(p)
            try
                total += Float64(filesize(p))
            catch
            end
        end
    end
    return total
end

function update_system_gauges!(mc::MetricsCollector, started_at::Float64, db_path::AbstractString)
    uptime = started_at > 0.0 ? max(0.0, time() - started_at) : 0.0
    Prometheus.set(mc.uptime_seconds, uptime)
    Prometheus.set(mc.sys_total_mem_bytes, Float64(Sys.total_memory()))
    Prometheus.set(mc.sys_free_mem_bytes, Float64(Sys.free_memory()))
    Prometheus.set(mc.sys_loadavg_1m, _read_loadavg_1m())
    Prometheus.set(mc.sqlite_size_bytes, _sqlite_total_bytes(db_path))
    return nothing
end

function update_service_gauges!(
    h::ServiceMetricsHandles;
    active_ips::Int,
    tracked_subnets::Int,
    active_bans::Int,
    mode::Symbol,
    alpha::Float32,
    buf_size::Int,
    buf_ips::Int,
    buf_subnets::Int,
    buf_max_share::Float64,
    fb_tp::Int,
    fb_fp::Int,
)
    Prometheus.set(h.active_ips, active_ips)
    Prometheus.set(h.tracked_subnets, tracked_subnets)
    Prometheus.set(h.active_bans, active_bans)
    mode_val = mode === :hybrid ? 2 : (mode === :cold_start ? 1 : 0)
    Prometheus.set(h.engine_mode, mode_val)
    Prometheus.set(h.hybrid_alpha, Float64(alpha))
    Prometheus.set(h.normal_buf_samples, buf_size)
    Prometheus.set(h.normal_buf_ips, buf_ips)
    Prometheus.set(h.normal_buf_subnets, buf_subnets)
    Prometheus.set(h.normal_buf_max_share, buf_max_share)
    Prometheus.set(h.feedback_tp, fb_tp)
    Prometheus.set(h.feedback_fp, fb_fp)
    return nothing
end

function render_metrics(mc::MetricsCollector, sync_fn::Function)::String
    lock(mc.scrape_lock) do
        sync_fn()
        io = IOBuffer()
        Prometheus.expose(io, mc.registry)
        return String(take!(io))
    end
end

function write_textfile_atomic(mc::MetricsCollector, sync_fn::Function, path::AbstractString)
    isempty(strip(path)) && return false
    body = render_metrics(mc, sync_fn)
    mkpath(dirname(abspath(path)))
    tmp = path * ".tmp"
    write(tmp, body)
    mv(tmp, path; force=true)
    return true
end

# ---------------------------------------------------------------------------
# Lightweight Zero-Dependency HTTP/1.1 Exporter over Sockets
# ---------------------------------------------------------------------------

function _write_http_response(sock::IO, status::AbstractString, content_type::AbstractString, body::AbstractString)
    nbytes = ncodeunits(body)
    resp = "HTTP/1.1 $(status)\r\n" *
           "Content-Type: $(content_type)\r\n" *
           "Content-Length: $(nbytes)\r\n" *
           "Connection: close\r\n" *
           "\r\n" *
           body
    write(sock, resp)
    flush(sock)
end

function _handle_http_client(sock::TCPSocket, mc::MetricsCollector, sync_fn::Function)
    try
        req_line = readline(sock)
        isempty(strip(req_line)) && return
        ncodeunits(req_line) > 4096 && return

        # Drain HTTP headers (bounded to 64 lines to prevent slow-header DoS)
        for _ in 1:64
            eof(sock) && break
            hdr = readline(sock)
            isempty(strip(hdr)) && break
        end

        parts = split(strip(req_line))
        length(parts) >= 2 || begin
            _write_http_response(sock, "400 Bad Request", "text/plain; charset=utf-8", "bad request\n")
            return
        end
        method = uppercase(parts[1])
        raw_path = parts[2]
        path = first(split(raw_path, '?'))

        if method != "GET" && method != "HEAD"
            _write_http_response(sock, "405 Method Not Allowed", "text/plain; charset=utf-8", "method not allowed\n")
            return
        end

        if path == "/metrics"
            body = render_metrics(mc, sync_fn)
            _write_http_response(sock, "200 OK", "text/plain; version=0.0.4; charset=utf-8", method == "HEAD" ? "" : body)
        elseif path == "/healthz"
            body = "{\"ok\":true}\n"
            _write_http_response(sock, "200 OK", "application/json", method == "HEAD" ? "" : body)
        else
            _write_http_response(sock, "404 Not Found", "text/plain; charset=utf-8", "not found\n")
        end
    catch e
        @debug "Metrics HTTP client error" exception=e
    finally
        try
            close(sock)
        catch
        end
    end
end

function start_metrics_server!(mc::MetricsCollector, sync_fn::Function)
    mc.cfg.enabled || return mc
    addr = parse(IPAddr, mc.cfg.host)
    srv = listen(addr, mc.cfg.port)
    _, actual_port = getsockname(srv)
    mc.server = srv
    mc.bound_port = Int(actual_port)
    mc.running[] = true
    mc.task = @async begin
        while mc.running[]
            client = try
                accept(srv)
            catch e
                mc.running[] && @debug "Metrics server accept interrupted" exception=e
                break
            end
            @async _handle_http_client(client, mc, sync_fn)
        end
    end
    @info "MLBan Prometheus metrics server listening" host=mc.cfg.host port=mc.bound_port
    return mc
end

function stop_metrics_server!(mc::MetricsCollector)
    mc.running[] = false
    if mc.server !== nothing
        try
            close(mc.server)
        catch
        end
        mc.server = nothing
    end
    if mc.task !== nothing
        try
            wait(mc.task)
        catch
        end
        mc.task = nothing
    end
    return mc
end

end # module Metrics
