module Daemon

using Logging
using ..Types: LogEntry, SSHEvent, SMTPEvent, FTPEvent, ServiceEvent, FeatureVector, Decision,
               NUM_FEATURES, ZERO_ROBUST, ZERO_SUBNET, IPIntelContext, EMPTY_INTEL
using ..GeoIP: GeoIPResolver, lookup_geoip, reload_geoip!
using ..ThreatIntel: ThreatIntelStore, load_intel_feeds!, evaluate_intel, feed_entry_counts
using ..Alerts: AlertManager, AlertEvent, start_alerts!, stop_alerts!, enqueue_alert!, send_test_alert!
using ..Config: MLBanConfig, ServiceConfig, enabled_services
using ..Tailer: LogTailer, tail_loop!, JournalTailer, journal_loop!, stop_journal_tailer!
using ..Parser: parse_service_line
using ..Features: SlidingWindowStore, ingest!, extract_features, extract_all, evict_stale!,
                  is_flash_crowd, active_ip_count, event_is_bad, event_target_hash
using ..SubnetAggregator: SubnetTracker, observe_subnet!, subnet_signals, evict_subnets!,
                          tracked_subnet_count, subnet_cidr_for
using ..SubnetDetector: should_ban_subnet_cidr
using ..HybridEngine: HybridDetector, evaluate_ip!, inspect_ip, retrain_hybrid!, save_engine, load_engine!,
                      engine_mode, purge_ip!, normal_buffer_stats
using ..Storage: SQLiteStore, open_store, close_store!, record_decision!, record_feedback_for_ip!,
                 fetch_feedback_rows, fetch_attack_canary, fetch_recent_decisions, fetch_ip_history,
                 record_model_run!, feedback_counts, last_ban_timestamp, services_with_decisions
using ..Actuator: BanActuator, execute_ban!, execute_unban!, active_ban_count, is_currently_banned,
                  consume_pending_unban!, clear_active_ban!, is_ban_expired, canonicalize_ip,
                  ip_actuator_state
using ..ControlSocket: ControlServer, start_control_server!, stop_control_server!
using ..Metrics: MetricsCollector, ServiceMetricsHandles, register_service_metrics!, inc_metric!,
                 record_eval_metric!, record_member_ban!, record_retrain_metric!, record_unban_metric!,
                 record_intel_hit!, record_alert_metric!, update_intel_entries!,
                 update_system_gauges!, update_service_gauges!, render_metrics, write_textfile_atomic,
                 start_metrics_server!, stop_metrics_server!

export ServicePipeline, MLBanDaemon, start_daemon!, stop_daemon!, process_log_line!, handle_control_command!

mutable struct ServicePipeline
    name::Symbol
    cfg::ServiceConfig
    file_tailers::Vector{LogTailer}
    journal_tailer::Union{JournalTailer,Nothing}
    windows::SlidingWindowStore
    subnets::SubnetTracker
    engine::HybridDetector
    actuator::BanActuator
    metrics::ServiceMetricsHandles
    lines_processed::Int
    ignored_lines::Int
    parse_errors::Int
    lock::ReentrantLock
end

function ServicePipeline(
    sc::ServiceConfig,
    model_dir::AbstractString,
    metrics_handles::ServiceMetricsHandles;
    cmd_runner::Union{Function,Nothing}=nothing,
)
    ftailers = [LogTailer(p; poll_interval_ms=sc.poll_interval_ms, start_at_end=sc.start_at_end) for p in sc.paths]
    jtailer = if !isempty(sc.journal_units) || !isempty(sc.journal_cmd)
        JournalTailer(sc.journal_units; custom_cmd=sc.journal_cmd, start_at_end=sc.start_at_end)
    else
        nothing
    end
    windows = SlidingWindowStore(sc.windows; service=sc.name)
    subnets = SubnetTracker(sc.windows.long_window_sec; max_subnets=sc.ensemble.max_subnets)
    engine = HybridDetector(sc.ml; service=sc.name, ensemble=sc.ensemble)
    actuator = cmd_runner === nothing ? BanActuator(sc.actuator) : BanActuator(sc.actuator; cmd_runner=cmd_runner)

    mpath = joinpath(model_dir, "hybrid_$(sc.name).jls")
    if load_engine!(engine, mpath)
        @info "Loaded persisted MLBan model" service=sc.name path=mpath mode=engine_mode(engine)
    end
    return ServicePipeline(sc.name, sc, ftailers, jtailer, windows, subnets, engine, actuator, metrics_handles, 0, 0, 0, ReentrantLock())
end

mutable struct MLBanDaemon
    cfg::MLBanConfig
    service_order::Vector{Symbol}
    pipelines::Dict{Symbol,ServicePipeline}
    storage::SQLiteStore
    control::ControlServer
    metrics::MetricsCollector
    geoip::GeoIPResolver
    intel::ThreatIntelStore
    alerts::AlertManager
    running::Ref{Bool}
    tasks::Vector{Task}
    started_at::Float64
end

function MLBanDaemon(
    cfg::MLBanConfig;
    cmd_runner::Union{Function,Nothing}=nothing,
    alert_http_post::Union{Function,Nothing}=nothing,
    intel_downloader::Union{Function,Nothing}=nothing,
)
    svcs = enabled_services(cfg)
    metrics = MetricsCollector(cfg.metrics)
    pipelines = Dict{Symbol,ServicePipeline}()
    for svc in svcs
        h = register_service_metrics!(metrics, svc)
        pipelines[svc] = ServicePipeline(cfg.services[svc], cfg.daemon.model_dir, h; cmd_runner=cmd_runner)
    end
    storage = open_store(cfg.daemon.db_path)
    control = ControlServer(cfg.daemon.socket_path)
    geoip = GeoIPResolver(; enabled=cfg.geoip.enabled, country_db_path=cfg.geoip.country_db_path, asn_db_path=cfg.geoip.asn_db_path)
    intel = intel_downloader === nothing ? ThreatIntelStore(cfg.intel) : ThreatIntelStore(cfg.intel; downloader=intel_downloader)
    update_intel_entries!(metrics, feed_entry_counts(intel))
    on_alert_metric = (ch, st) -> record_alert_metric!(metrics, ch, st)
    alerts = alert_http_post === nothing ? AlertManager(cfg.alerts; on_metric=on_alert_metric) : AlertManager(cfg.alerts; http_post=alert_http_post, on_metric=on_alert_metric)
    return MLBanDaemon(cfg, svcs, pipelines, storage, control, metrics, geoip, intel, alerts, Ref(false), Task[], 0.0)
end

function _model_snapshot_path(d::MLBanDaemon, svc::Symbol)::String
    return joinpath(d.cfg.daemon.model_dir, "hybrid_$(svc).jls")
end

@inline function _event_ip_ts(ev::ServiceEvent)::Tuple{String,Float64}
    return (ev.ip, ev.timestamp)
end

"""
Process a single raw log line through a specific `service` pipeline
(`Parser` -> `Features` -> `HybridEngine` -> `Actuator` -> `SQLite`).
"""
function process_log_line!(d::MLBanDaemon, service::Symbol, line::AbstractString)::Union{Decision,Nothing}
    pipe = get(d.pipelines, service, nothing)
    pipe === nothing && return nothing

    ev, ignored = parse_service_line(line; format=pipe.cfg.format)
    if ev === nothing
        if ignored
            pipe.ignored_lines += 1
            inc_metric!(pipe.metrics.lines_ignored)
        else
            pipe.parse_errors += 1
            inc_metric!(pipe.metrics.parse_errors)
        end
        return nothing
    end
    pipe.lines_processed += 1
    inc_metric!(pipe.metrics.lines_processed)
    ip, ts = _event_ip_ts(ev)
    is_bad = event_is_bad(ev)

    intel_ctx = evaluate_intel(d.geoip, d.intel, ip; is_bad_event=is_bad)
    if intel_ctx.policy_member !== :none
        record_intel_hit!(d.metrics, pipe.name, intel_ctx.policy_member)
    end

    early_bad = pipe.cfg.ensemble.enabled ? pipe.cfg.ensemble.early_eval_bad_events : 0
    should_eval = lock(pipe.lock) do
        observe_subnet!(pipe.subnets, ip, ts, is_bad, event_target_hash(ev))
        ingest!(pipe.windows, ev, pipe.cfg.ml.min_requests_to_score; early_eval_bad_events=early_bad)
    end
    if !should_eval && !intel_ctx.force_ban
        return nothing
    end

    t0_ns = time_ns()
    fv, rs, ss, flash = lock(pipe.lock) do
        f, r = extract_all(pipe.windows, ip, ts)
        s = subnet_signals(pipe.subnets, ip, ts)
        fc = is_flash_crowd(
            pipe.windows.global_baseline,
            active_ip_count(pipe.windows);
            rate_multiplier=pipe.cfg.ml.flash_crowd_rate_multiplier,
        )
        (f, r, s, fc)
    end
    if fv === nothing
        intel_ctx.force_ban || return nothing
        fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
        rs = ZERO_ROBUST
    end

    dec = evaluate_ip!(pipe.engine, ip, fv, ts; flash_crowd=flash, robust=rs, subnet=ss, intel=intel_ctx)
    eval_dur = (time_ns() - t0_ns) * 1e-9
    if dec.reason == "warming_up_outlier_skipped"
        inc_metric!(pipe.metrics.warmup_outliers_rejected)
    end

    if dec.action === :ban
        record_member_ban!(pipe.metrics, dec.member)
        cidr = (dec.member === :subnet && should_ban_subnet_cidr(ss, pipe.cfg.ensemble)) ? subnet_cidr_for(ip) : nothing
        jitter = (d.running[] && pipe.cfg.ensemble.enabled && !intel_ctx.force_ban) ? Float64(pipe.cfg.ensemble.ban_jitter_sec) : 0.0
        if jitter > 0.0
            delay = rand() * jitter
            @async begin
                sleep(delay)
                final_dec = execute_ban!(pipe.actuator, dec; subnet_cidr=cidr)
                record_eval_metric!(pipe.metrics, final_dec.action, eval_dur, final_dec.score_final)
                startswith(final_dec.reason, "fail2ban_error:") && inc_metric!(pipe.metrics.f2b_errors)
                if final_dec.action in (:ban, :dry_ban, :circuit_break)
                    record_decision!(d.storage, final_dec)
                    enqueue_alert!(d.alerts, AlertEvent(final_dec, pipe.cfg.actuator.jail_name))
                end
            end
            return dec
        else
            final_dec = execute_ban!(pipe.actuator, dec; subnet_cidr=cidr)
            record_eval_metric!(pipe.metrics, final_dec.action, eval_dur, final_dec.score_final)
            startswith(final_dec.reason, "fail2ban_error:") && inc_metric!(pipe.metrics.f2b_errors)
            if final_dec.action in (:ban, :dry_ban, :circuit_break)
                record_decision!(d.storage, final_dec)
                enqueue_alert!(d.alerts, AlertEvent(final_dec, pipe.cfg.actuator.jail_name))
            end
            return final_dec
        end
    end
    record_eval_metric!(pipe.metrics, dec.action, eval_dur, dec.score_final)
    return dec
end

function _sync_metrics!(d::MLBanDaemon)
    update_system_gauges!(d.metrics, d.started_at, d.cfg.daemon.db_path)
    for svc in d.service_order
        pipe = d.pipelines[svc]
        a_ips, t_subs = lock(pipe.lock) do
            (active_ip_count(pipe.windows), tracked_subnet_count(pipe.subnets))
        end
        bstats = normal_buffer_stats(pipe.engine)
        fb = feedback_counts(d.storage; service=pipe.name)
        update_service_gauges!(
            pipe.metrics;
            active_ips=a_ips,
            tracked_subnets=t_subs,
            active_bans=active_ban_count(pipe.actuator),
            mode=engine_mode(pipe.engine),
            alpha=pipe.engine.alpha,
            buf_size=bstats.size,
            buf_ips=bstats.distinct_ips,
            buf_subnets=bstats.distinct_subnets,
            buf_max_share=bstats.max_ip_share,
            fb_tp=fb.tp,
            fb_fp=fb.fp,
        )
    end
    return nothing
end

function _retrain_service!(d::MLBanDaemon, pipe::ServicePipeline; force::Bool=false)
    t0_ns = time_ns()
    rows = fetch_feedback_rows(d.storage, pipe.name; max_per_ip=pipe.cfg.ml.poison_feedback_per_ip_cap)
    canary = fetch_attack_canary(d.storage, pipe.name; limit=256)
    metrics = retrain_hybrid!(pipe.engine, rows; canary=canary, force=force)
    mpath = _model_snapshot_path(d, pipe.name)
    if metrics.mode !== :rejected_poison_guard
        save_engine(pipe.engine, mpath)
    else
        enqueue_alert!(
            d.alerts,
            AlertEvent(:poison_guard, pipe.name, "", time(), 0.0f0, :allow, pipe.engine.last_guard_reason, pipe.cfg.actuator.jail_name, "", UInt32(0), "", gethostname()),
        )
    end
    record_model_run!(d.storage, metrics, mpath)
    dt = (time_ns() - t0_ns) * 1e-9
    res_sym = if metrics.mode === :rejected_poison_guard
        :rejected_poison_guard
    elseif force
        :forced
    else
        :accepted
    end
    record_retrain_metric!(pipe.metrics, res_sym, dt)
    return metrics
end

function _resolve_service_arg(d::MLBanDaemon, raw_svc::Any; allow_all::Bool=true)::Tuple{Bool,Union{Symbol,Nothing},String}
    s = lowercase(strip(string(something(raw_svc, ""))))
    if isempty(s) || s == "all"
        if allow_all
            return (true, nothing, "")
        elseif length(d.service_order) == 1
            return (true, first(d.service_order), "")
        else
            return (false, nothing, "missing or ambiguous 'service' (enabled: $(join(String.(d.service_order), ", ")))")
        end
    end
    sym = Symbol(s)
    if !haskey(d.pipelines, sym)
        return (false, nothing, "unknown or disabled service '$s' (enabled: $(join(String.(d.service_order), ", ")))")
    end
    return (true, sym, "")
end

function _pipeline_status_dict(d::MLBanDaemon, pipe::ServicePipeline)::Dict{String,Any}
    fb = feedback_counts(d.storage; service=pipe.name)
    bstats = normal_buffer_stats(pipe.engine)
    return Dict{String,Any}(
        "service" => String(pipe.name),
        "jail_name" => pipe.cfg.actuator.jail_name,
        "actuator_mode" => String(pipe.cfg.actuator.mode),
        "engine_mode" => String(engine_mode(pipe.engine)),
        "lines_processed" => pipe.lines_processed,
        "ignored_lines" => pipe.ignored_lines,
        "parse_errors" => pipe.parse_errors,
        "active_ips" => lock(() -> active_ip_count(pipe.windows), pipe.lock),
        "tracked_subnets" => lock(() -> tracked_subnet_count(pipe.subnets), pipe.lock),
        "active_bans" => active_ban_count(pipe.actuator),
        "total_bans" => pipe.actuator.total_bans,
        "total_dry_bans" => pipe.actuator.total_dry_bans,
        "total_circuit_breaks" => pipe.actuator.total_circuit_breaks,
        "bans_by_member" => Dict{String,Int}(String(k) => v for (k, v) in pipe.engine.bans_by_member),
        "warmup_rejected" => pipe.engine.warmup_rejected,
        "normal_buffer_size" => bstats.size,
        "normal_buffer_distinct_ips" => bstats.distinct_ips,
        "normal_buffer_distinct_subnets" => bstats.distinct_subnets,
        "normal_buffer_max_ip_share" => bstats.max_ip_share,
        "poison_rejected_retrains" => pipe.engine.poison_rejected_retrains,
        "last_guard_reason" => pipe.engine.last_guard_reason,
        "feedback_tp" => fb.tp,
        "feedback_fp" => fb.fp,
    )
end

"""
Handle JSON control commands over the Unix Domain Socket.
"""
function _explain_service_ip(d::MLBanDaemon, pipe::ServicePipeline, canon_ip::AbstractString, intel::IPIntelContext, now_ts::Float64)::Dict{String,Any}
    act_state = ip_actuator_state(pipe.actuator, canon_ip, now_ts)
    w_count, last_seen, fv, rs, ss, flash = lock(pipe.lock) do
        w = get(pipe.windows.windows, canon_ip, nothing)
        wc = w === nothing ? 0 : w.count
        ls = w === nothing ? 0.0 : w.last_seen
        ref_ts = ls > 0.0 ? ls : now_ts
        f, r = extract_all(pipe.windows, canon_ip, ref_ts)
        s = subnet_signals(pipe.subnets, canon_ip, ref_ts)
        fc = is_flash_crowd(
            pipe.windows.global_baseline,
            active_ip_count(pipe.windows);
            rate_multiplier=pipe.cfg.ml.flash_crowd_rate_multiplier,
        )
        (wc, ls, f, r, s, fc)
    end

    live_eval = fv === nothing ? nothing : inspect_ip(pipe.engine, canon_ip, fv; flash_crowd=flash, robust=rs, subnet=ss, intel=intel)
    rtau = pipe.cfg.ensemble.robust_tau
    rnames = if pipe.name === :ssh
        ("fails_long", "distinct_failed_users_long", "invalid_users_long", "fails_per_min_long")
    elseif pipe.name === :smtp
        ("sasl_fails_long", "distinct_failed_accts_long", "rcpt_5xx_long", "fails_per_min_long")
    elseif pipe.name === :ftp
        ("ftp_fails_long", "distinct_failed_users_long", "invalid_or_abuse_long", "fails_per_min_long")
    else
        ("err_4xx_long", "distinct_404_long", "err_5xx_slow_long", "bad_per_min_long")
    end

    hist = fetch_ip_history(d.storage, canon_ip; service=pipe.name, limit=10)
    return Dict{String,Any}(
        "service" => String(pipe.name),
        "engine_mode" => String(engine_mode(pipe.engine)),
        "actuator" => act_state,
        "window" => Dict{String,Any}(
            "events_in_window" => w_count,
            "min_requests_to_score" => pipe.cfg.ml.min_requests_to_score,
            "last_seen_ago_sec" => last_seen > 0.0 ? round(max(0.0, now_ts - last_seen); digits=1) : nothing,
        ),
        "live_evaluation" => live_eval,
        "robust_signals" => Dict{String,Any}(
            rnames[1] => Dict("value" => round(Float64(rs[1]); digits=2), "tau" => Float64(rtau[1])),
            rnames[2] => Dict("value" => round(Float64(rs[2]); digits=2), "tau" => Float64(rtau[2])),
            rnames[3] => Dict("value" => round(Float64(rs[3]); digits=2), "tau" => Float64(rtau[3])),
            rnames[4] => Dict("value" => round(Float64(rs[5]); digits=2), "tau" => Float64(rtau[4])),
            "worst_subbucket_bad_ratio" => round(Float64(rs[4]); digits=3),
        ),
        "subnet_signals" => Dict{String,Any}(
            "subnet" => something(subnet_cidr_for(canon_ip), ""),
            "distinct_ips" => Int(round(ss.distinct_ips)),
            "bad_ips" => Int(round(ss.bad_ips)),
            "bad_events" => Int(round(ss.bad_events)),
            "distinct_targets" => Int(round(ss.distinct_targets)),
            "tau_ips" => Float64(pipe.cfg.ensemble.subnet_tau_ips),
            "tau_events" => Float64(pipe.cfg.ensemble.subnet_tau_events),
        ),
        "history" => hist,
    )
end

function handle_control_command!(d::MLBanDaemon, req::Dict{String,Any})::Dict{String,Any}
    cmd = lowercase(string(get(req, "cmd", "")))

    if cmd == "ping"
        return Dict{String,Any}("ok" => true, "pong" => true)
    elseif cmd == "status"
        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)

        uptime = d.started_at > 0.0 ? round(time() - d.started_at; digits=1) : 0.0
        target_svcs = svc_filter === nothing ? d.service_order : [svc_filter]
        svc_map = Dict{String,Any}()
        tot_lines = 0
        tot_ignored = 0
        tot_err = 0
        tot_ips = 0
        tot_abans = 0
        tot_bans = 0
        tot_dry = 0
        tot_cb = 0
        tot_tp = 0
        tot_fp = 0

        for s in target_svcs
            p = d.pipelines[s]
            pdict = _pipeline_status_dict(d, p)
            svc_map[String(s)] = pdict
            tot_lines += pdict["lines_processed"]
            tot_ignored += pdict["ignored_lines"]
            tot_err += pdict["parse_errors"]
            tot_ips += pdict["active_ips"]
            tot_abans += pdict["active_bans"]
            tot_bans += pdict["total_bans"]
            tot_dry += pdict["total_dry_bans"]
            tot_cb += pdict["total_circuit_breaks"]
            tot_tp += pdict["feedback_tp"]
            tot_fp += pdict["feedback_fp"]
        end

        return Dict{String,Any}(
            "ok" => true,
            "uptime_sec" => uptime,
            "enabled_services" => String.(d.service_order),
            "lines_processed" => tot_lines,
            "ignored_lines" => tot_ignored,
            "parse_errors" => tot_err,
            "active_ips" => tot_ips,
            "active_bans" => tot_abans,
            "total_bans" => tot_bans,
            "total_dry_bans" => tot_dry,
            "total_circuit_breaks" => tot_cb,
            "feedback_tp" => tot_tp,
            "feedback_fp" => tot_fp,
            "services" => svc_map,
        )
    elseif cmd == "unban"
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return Dict{String,Any}("ok" => false, "error" => "missing 'ip'")
        canon_ip = canonicalize_ip(ip)
        canon_ip === nothing && return Dict{String,Any}("ok" => false, "error" => "invalid IP address: $ip")

        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        now_ts = Float64(get(req, "now_ts", time()))

        target_svcs = if svc_filter !== nothing
            [svc_filter]
        else
            # Unban across services where IP is currently banned or had recorded decisions;
            # if none, apply immunity across all enabled services.
            active_hits = Symbol[s for s in d.service_order if is_currently_banned(d.pipelines[s].actuator, canon_ip, now_ts)]
            db_hits = Symbol[s for s in services_with_decisions(d.storage, canon_ip) if haskey(d.pipelines, s)]
            combined = unique(vcat(active_hits, db_hits))
            isempty(combined) ? copy(d.service_order) : combined
        end

        total_fb = 0
        unbanned_svcs = String[]
        msgs = String[]
        for s in target_svcs
            pipe = d.pipelines[s]
            ok, msg = execute_unban!(pipe.actuator, canon_ip; invoke_fail2ban=true, now_ts=now_ts)
            if ok
                record_unban_metric!(pipe.metrics, :admin)
                push!(unbanned_svcs, String(s))
                push!(msgs, "$(s): $(msg)")
                fallback_fv = lock(pipe.lock) do
                    extract_features(pipe.windows, canon_ip, now_ts)
                end
                total_fb += record_feedback_for_ip!(d.storage, s, canon_ip, 0, "admin_unban"; fallback_fv=fallback_fv, now_ts=now_ts)
            end
        end

        return Dict{String,Any}(
            "ok" => true,
            "ip" => canon_ip,
            "services" => unbanned_svcs,
            "message" => join(msgs, "; "),
            "feedback_recorded" => total_fb,
        )
    elseif cmd == "notify-unban"
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return Dict{String,Any}("ok" => false, "error" => "missing 'ip'")
        canon_ip = canonicalize_ip(ip)
        canon_ip === nothing && return Dict{String,Any}("ok" => false, "error" => "invalid IP address: $ip")

        ok_s, svc_sym, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=false)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        pipe = d.pipelines[svc_sym::Symbol]
        now_ts = Float64(get(req, "now_ts", time()))

        if consume_pending_unban!(pipe.actuator, canon_ip, now_ts)
            return Dict{String,Any}(
                "ok" => true,
                "service" => String(pipe.name),
                "ip" => canon_ip,
                "message" => "dedup_pending_unban",
                "feedback_recorded" => 0,
            )
        end

        banned_at = last_ban_timestamp(d.storage, pipe.name, canon_ip)
        if is_ban_expired(pipe.actuator, banned_at, now_ts)
            clear_active_ban!(pipe.actuator, canon_ip)
            record_unban_metric!(pipe.metrics, :expired_ignored)
            return Dict{String,Any}(
                "ok" => true,
                "service" => String(pipe.name),
                "ip" => canon_ip,
                "message" => "ban_expired_ignored",
                "feedback_recorded" => 0,
            )
        end

        ok, msg = execute_unban!(pipe.actuator, canon_ip; invoke_fail2ban=false, now_ts=now_ts)
        !ok && return Dict{String,Any}("ok" => false, "error" => msg)
        record_unban_metric!(pipe.metrics, :fail2ban_hook)

        fallback_fv = lock(pipe.lock) do
            extract_features(pipe.windows, canon_ip, now_ts)
        end
        n_fb = record_feedback_for_ip!(d.storage, pipe.name, canon_ip, 0, "fail2ban_unban"; fallback_fv=fallback_fv, now_ts=now_ts)
        return Dict{String,Any}(
            "ok" => true,
            "service" => String(pipe.name),
            "ip" => canon_ip,
            "message" => msg,
            "feedback_recorded" => n_fb,
        )
    elseif cmd == "ban"
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return Dict{String,Any}("ok" => false, "error" => "missing 'ip'")
        canon_ip = canonicalize_ip(ip)
        canon_ip === nothing && return Dict{String,Any}("ok" => false, "error" => "invalid IP address: $ip")

        ok_s, svc_sym, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=false)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        pipe = d.pipelines[svc_sym::Symbol]
        now_ts = Float64(get(req, "now_ts", time()))

        fv = lock(pipe.lock) do
            something(extract_features(pipe.windows, canon_ip, now_ts), ntuple(_ -> 0.0f0, NUM_FEATURES))
        end
        dec = Decision(pipe.name, canon_ip, now_ts, 1.0f0, 1.0f0, 1.0f0, pipe.cfg.ml.ban_threshold, :ban, "manual_admin_ban", fv)
        final_dec = execute_ban!(pipe.actuator, dec; force=true)
        record_member_ban!(pipe.metrics, :manual)
        purge_ip!(pipe.engine, canon_ip)
        did = record_decision!(d.storage, final_dec)
        record_feedback_for_ip!(d.storage, pipe.name, canon_ip, 1, "admin_ban"; fallback_fv=fv, max_decisions=1, now_ts=now_ts)
        return Dict{String,Any}(
            "ok" => true,
            "service" => String(pipe.name),
            "ip" => canon_ip,
            "action" => String(final_dec.action),
            "decision_id" => did,
        )
    elseif cmd == "recent"
        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        lim = Int(get(req, "limit", 20))
        return Dict{String,Any}(
            "ok" => true,
            "decisions" => fetch_recent_decisions(d.storage; service=svc_filter, limit=clamp(lim, 1, 500)),
        )
    elseif cmd == "retrain"
        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        force = Bool(get(req, "force", false))
        target_svcs = svc_filter === nothing ? d.service_order : [svc_filter]
        results = Dict{String,Any}()
        for s in target_svcs
            pipe = d.pipelines[s]
            m = _retrain_service!(d, pipe; force=force)
            results[String(s)] = Dict{String,Any}(
                "mode" => String(m.mode),
                "forced" => force,
                "guard_reason" => pipe.engine.last_guard_reason,
                "n_unsupervised" => m.n_unsupervised,
                "n_feedback_tp" => m.n_feedback_tp,
                "n_feedback_fp" => m.n_feedback_fp,
                "alpha" => Float64(m.alpha),
                "fp_suppression_rate" => Float64(m.fp_suppression_rate),
            )
        end
        return Dict{String,Any}("ok" => true, "services" => results)
    elseif cmd == "metrics"
        body = render_metrics(d.metrics, () -> _sync_metrics!(d))
        return Dict{String,Any}("ok" => true, "format" => "prometheus", "body" => body)
    elseif cmd == "explain"
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return Dict{String,Any}("ok" => false, "error" => "missing 'ip'")
        canon_ip = canonicalize_ip(ip)
        canon_ip === nothing && return Dict{String,Any}("ok" => false, "error" => "invalid IP address: $ip")

        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        now_ts = Float64(get(req, "now_ts", time()))

        intel_ctx = evaluate_intel(d.geoip, d.intel, canon_ip; is_bad_event=false)
        target_svcs = svc_filter === nothing ? d.service_order : [svc_filter]
        svc_reports = Dict{String,Any}()
        for s in target_svcs
            svc_reports[String(s)] = _explain_service_ip(d, d.pipelines[s], canon_ip, intel_ctx, now_ts)
        end

        return Dict{String,Any}(
            "ok" => true,
            "ip" => canon_ip,
            "subnet" => something(subnet_cidr_for(canon_ip), ""),
            "intel" => Dict{String,Any}(
                "country" => intel_ctx.country,
                "asn" => Int(intel_ctx.asn),
                "as_org" => intel_ctx.as_org,
                "feeds" => intel_ctx.feeds,
                "policy_mode" => String(d.cfg.intel.enabled ? d.cfg.intel.mode : :disabled),
                "score_boost" => round(Float64(intel_ctx.score_boost); digits=3),
                "force_ban" => intel_ctx.force_ban,
                "policy_reason" => intel_ctx.policy_reason,
            ),
            "services" => svc_reports,
        )
    elseif cmd == "intel-reload"
        geo_reloaded = reload_geoip!(d.geoip; force=true)
        counts = d.cfg.intel.enabled ? load_intel_feeds!(d.intel; allow_network=true) : Dict{String,Int}()
        update_intel_entries!(d.metrics, counts)
        return Dict{String,Any}(
            "ok" => true,
            "geoip_reloaded" => geo_reloaded,
            "feeds" => counts,
        )
    elseif cmd == "alert-test"
        return send_test_alert!(d.alerts)
    else
        return Dict{String,Any}("ok" => false, "error" => "unknown command: $cmd")
    end
end

function start_daemon!(d::MLBanDaemon)
    d.running[] = true
    d.started_at = time()

    start_control_server!(d.control, req -> handle_control_command!(d, req))
    start_metrics_server!(d.metrics, () -> _sync_metrics!(d))
    start_alerts!(d.alerts)

    if d.cfg.intel.enabled && !isempty(d.cfg.intel.feeds)
        intel_init = @async begin
            counts = load_intel_feeds!(d.intel; allow_network=true)
            update_intel_entries!(d.metrics, counts)
        end
        push!(d.tasks, intel_init)
    end

    for svc in d.service_order
        pipe = d.pipelines[svc]
        for ft in pipe.file_tailers
            tsk = @async tail_loop!(ft, line -> process_log_line!(d, svc, line), d.running)
            push!(d.tasks, tsk)
        end
        if pipe.journal_tailer !== nothing
            jt = pipe.journal_tailer
            tsk = @async journal_loop!(jt, line -> process_log_line!(d, svc, line), d.running)
            push!(d.tasks, tsk)
        end
    end

    min_retrain_min = minimum(d.pipelines[s].cfg.ml.retrain_interval_minutes for s in d.service_order)
    retrain_sec = max(60.0, min_retrain_min * 60.0)
    intel_refresh_sec = max(60.0, d.cfg.intel.refresh_interval_minutes * 60.0)
    gc_task = @async begin
        last_retrain = time()
        last_intel_refresh = time()
        while d.running[]
            sleep(min(d.cfg.daemon.gc_interval_sec, 2.0))
            d.running[] || break
            now_ts = time()
            for svc in d.service_order
                pipe = d.pipelines[svc]
                lock(pipe.lock) do
                    evict_stale!(pipe.windows, now_ts)
                    evict_subnets!(pipe.subnets, now_ts)
                end
            end
            if d.cfg.geoip.enabled
                reload_geoip!(d.geoip; force=false)
            end
            if d.cfg.intel.enabled && !isempty(d.cfg.intel.feeds) && (now_ts - last_intel_refresh) >= intel_refresh_sec
                last_intel_refresh = now_ts
                try
                    counts = load_intel_feeds!(d.intel; allow_network=true)
                    update_intel_entries!(d.metrics, counts)
                catch e
                    @warn "Periodic Threat Intel refresh failed" exception=e
                end
            end
            if !isempty(d.cfg.metrics.textfile_path)
                try
                    write_textfile_atomic(d.metrics, () -> _sync_metrics!(d), d.cfg.metrics.textfile_path)
                catch e
                    @warn "Failed writing Prometheus textfile" path=d.cfg.metrics.textfile_path exception=e
                end
            end
            if (now_ts - last_retrain) >= retrain_sec
                last_retrain = now_ts
                for svc in d.service_order
                    try
                        _retrain_service!(d, d.pipelines[svc])
                    catch e
                        record_retrain_metric!(d.pipelines[svc].metrics, :error, -1.0)
                        @warn "Periodic retrain failed" service=svc exception=e
                    end
                end
            end
        end
    end
    push!(d.tasks, gc_task)
    @info "MLBan multi-service daemon started" socket=d.cfg.daemon.socket_path services=d.service_order
    return d
end

function stop_daemon!(d::MLBanDaemon)
    d.running[] = false
    stop_control_server!(d.control)
    stop_metrics_server!(d.metrics)
    stop_alerts!(d.alerts)
    for svc in d.service_order
        jt = d.pipelines[svc].journal_tailer
        jt !== nothing && stop_journal_tailer!(jt)
    end
    for tsk in d.tasks
        try
            wait(tsk)
        catch
        end
    end
    empty!(d.tasks)
    close_store!(d.storage)
    @info "MLBan daemon stopped"
end

end # module Daemon
