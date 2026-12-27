module Daemon

using Logging
using ..Types: LogEntry, SSHEvent, SMTPEvent, FTPEvent, VPNEvent, ServiceEvent, FeatureVector, Decision,
               NUM_FEATURES, SEQ_DIM, DEFAULT_TENANT, ZERO_ROBUST, ZERO_SUBNET, IPIntelContext, EMPTY_INTEL, CIDRRange
using ..GeoIP: GeoIPResolver, lookup_geoip, reload_geoip!
using ..ThreatIntel: ThreatIntelStore, load_intel_feeds!, evaluate_intel, feed_entry_counts
using ..Alerts: AlertManager, AlertEvent, start_alerts!, stop_alerts!, enqueue_alert!, send_test_alert!
using ..CrowdSec: check_lapi_status!, resolve_crowdsec_credentials
using ..Config: MLBanConfig, ServiceConfig, TenantConfig, enabled_services
using ..Tailer: LogTailer, tail_loop!, JournalTailer, journal_loop!, stop_journal_tailer!
using ..Parser: parse_service_line
using ..Features: SlidingWindowStore, ingest!, extract_features, extract_all, extract_event_sequence!,
                  evict_stale!, is_flash_crowd, active_ip_count, event_is_bad, event_target_hash
using ..SubnetAggregator: SubnetTracker, observe_subnet!, subnet_signals, evict_subnets!,
                          tracked_subnet_count, subnet_cidr_for
using ..SubnetDetector: should_ban_subnet_cidr
using ..SequenceModel: encode_seq_json
using ..HybridEngine: HybridDetector, evaluate_ip!, inspect_ip, retrain_hybrid!, save_engine, load_engine!,
                      engine_mode, purge_ip!, normal_buffer_stats
using ..Storage: SQLiteStore, open_store, close_store!, record_decision!, record_feedback_for_ip!,
                 fetch_feedback_rows, fetch_feedback_sequences, fetch_attack_canary, fetch_recent_decisions,
                 count_decisions, fetch_ip_history, record_model_run!, feedback_counts, last_ban_timestamp,
                 services_with_decisions, fetch_cluster_nodes, fetch_decisions_timeseries,
                 fetch_observability_summary, fetch_score_histogram,
                 upsert_tenant!, fetch_tenants, delete_tenant!,
                 add_whitelist_entry!, fetch_whitelist_entries, delete_whitelist_entry!
using ..Actuator: BanActuator, execute_ban!, execute_unban!, active_ban_count, is_currently_banned,
                  consume_pending_unban!, clear_active_ban!, is_ban_expired, canonicalize_ip,
                  ip_actuator_state, reconcile_crowdsec_unbans!,
                  add_whitelist_cidr!, remove_whitelist_cidr!, active_bans_list
using ..ControlSocket: ControlServer, start_control_server!, stop_control_server!
using ..Metrics: MetricsCollector, ServiceMetricsHandles, register_service_metrics!, inc_metric!,
                 record_eval_metric!, record_member_ban!, record_retrain_metric!, record_unban_metric!,
                 record_backend_metric!, record_intel_hit!, record_alert_metric!, record_cluster_metric!,
                 record_audit_metric!, update_plugins_gauge!, record_rest_metric!,
                 update_intel_entries!, update_system_gauges!, update_service_gauges!, render_metrics,
                 write_textfile_atomic, start_metrics_server!, stop_metrics_server!
using ..Cluster: ClusterManager, start_cluster!, stop_cluster!, enqueue_cluster_decision!,
                 enqueue_cluster_feedback!, publish_global_policy!, sync_agent_once!,
                 handle_cluster_http_request!, cluster_status_dict
using ..Audit: AuditLogger, record_audit!, fetch_audit_entries, verify_audit_chain
using ..Plugins: PluginManager, load_plugins!, reload_plugins!, list_plugins, set_plugin_enabled!,
                 run_parser_plugins, run_enricher_plugins, run_actuator_plugins
using ..RestAPI: RestRouter, handle_rest_request!
using ..WebUI: WebUIServer, start_webui_server!, stop_webui_server!

export ServicePipeline, MLBanDaemon, start_daemon!, stop_daemon!, process_log_line!,
       handle_control_command!, sync_crowdsec_unbans!

mutable struct ServicePipeline
    name::Symbol
    tenant_id::String
    cfg::ServiceConfig
    file_tailers::Vector{LogTailer}
    journal_tailer::Union{JournalTailer,Nothing}
    windows::SlidingWindowStore
    subnets::SubnetTracker
    engine::HybridDetector
    actuator::BanActuator
    metrics::ServiceMetricsHandles
    seq_buf::Matrix{Float32}
    lines_processed::Int
    ignored_lines::Int
    parse_errors::Int
    lock::ReentrantLock
end

function ServicePipeline(
    sc::ServiceConfig,
    model_dir::AbstractString,
    metrics_handles::ServiceMetricsHandles;
    tenant_id::AbstractString=DEFAULT_TENANT,
    cmd_runner::Union{Function,Nothing}=nothing,
    crowdsec_http_request::Union{Function,Nothing}=nothing,
)
    tid = isempty(strip(tenant_id)) ? DEFAULT_TENANT : lowercase(strip(String(tenant_id)))
    ftailers = [LogTailer(p; poll_interval_ms=sc.poll_interval_ms, start_at_end=sc.start_at_end) for p in sc.paths]
    jtailer = if !isempty(sc.journal_units) || !isempty(sc.journal_cmd) || sc.journal_kernel
        JournalTailer(sc.journal_units; custom_cmd=sc.journal_cmd, kernel=sc.journal_kernel, start_at_end=sc.start_at_end)
    else
        nothing
    end
    windows = SlidingWindowStore(sc.windows; service=sc.name)
    subnets = SubnetTracker(sc.windows.long_window_sec; max_subnets=sc.ensemble.max_subnets)
    engine = HybridDetector(sc.ml; service=sc.name, ensemble=sc.ensemble)
    actuator = if cmd_runner === nothing
        BanActuator(sc.actuator; crowdsec_http_request=crowdsec_http_request)
    else
        BanActuator(sc.actuator; cmd_runner=cmd_runner, crowdsec_http_request=crowdsec_http_request)
    end

    mfile = tid == DEFAULT_TENANT ? "hybrid_$(sc.name).jls" : "hybrid_$(tid)_$(sc.name).jls"
    mpath = joinpath(model_dir, mfile)
    if load_engine!(engine, mpath)
        @info "Loaded persisted MLBan model" tenant=tid service=sc.name path=mpath mode=engine_mode(engine)
    end
    seq_buf = zeros(Float32, SEQ_DIM, sc.ensemble.seq_len)
    return ServicePipeline(sc.name, tid, sc, ftailers, jtailer, windows, subnets, engine, actuator, metrics_handles, seq_buf, 0, 0, 0, ReentrantLock())
end

mutable struct MLBanDaemon
    cfg::MLBanConfig
    service_order::Vector{Symbol}
    pipelines::Dict{Symbol,ServicePipeline}
    tenant_pipelines::Dict{Tuple{String,Symbol},ServicePipeline}
    storage::SQLiteStore
    control::ControlServer
    metrics::MetricsCollector
    geoip::GeoIPResolver
    intel::ThreatIntelStore
    alerts::AlertManager
    cluster::ClusterManager
    audit::AuditLogger
    plugins::PluginManager
    rest::RestRouter
    webui::WebUIServer
    running::Ref{Bool}
    tasks::Vector{Task}
    started_at::Float64
end

function MLBanDaemon(
    cfg::MLBanConfig;
    cmd_runner::Union{Function,Nothing}=nothing,
    crowdsec_http_request::Union{Function,Nothing}=nothing,
    alert_http_post::Union{Function,Nothing}=nothing,
    intel_downloader::Union{Function,Nothing}=nothing,
    cluster_http_post::Union{Function,Nothing}=nothing,
    plugin_http_get::Union{Function,Nothing}=nothing,
    plugin_http_post::Union{Function,Nothing}=nothing,
)
    svcs = enabled_services(cfg)
    metrics = MetricsCollector(cfg.metrics)
    pipelines = Dict{Symbol,ServicePipeline}()
    tenant_pipelines = Dict{Tuple{String,Symbol},ServicePipeline}()
    for svc in svcs
        h = register_service_metrics!(metrics, svc)
        p = ServicePipeline(
            cfg.services[svc],
            cfg.daemon.model_dir,
            h;
            tenant_id=DEFAULT_TENANT,
            cmd_runner=cmd_runner,
            crowdsec_http_request=crowdsec_http_request,
        )
        pipelines[svc] = p
        tenant_pipelines[(DEFAULT_TENANT, svc)] = p
    end

    storage = open_store(cfg.daemon.db_path)

    # Instantiate additional configured tenants (isolated pipelines & models)
    for (tid, tcfg) in cfg.tenants
        tcfg.enabled || continue
        upsert_tenant!(storage, tid, tcfg.display_name; enabled=tcfg.enabled)
        for (svc, sc) in tcfg.services
            sc.enabled || continue
            h = haskey(metrics.services, svc) ? metrics.services[svc] : register_service_metrics!(metrics, svc)
            tenant_pipelines[(tid, svc)] = ServicePipeline(
                sc,
                cfg.daemon.model_dir,
                h;
                tenant_id=tid,
                cmd_runner=cmd_runner,
                crowdsec_http_request=crowdsec_http_request,
            )
        end
    end

    # Restore persisted dynamic whitelists into actuators
    for entry in fetch_whitelist_entries(storage)
        etid = string(entry["tenant_id"])
        ecidr = try
            CIDRRange(string(entry["cidr"]))
        catch
            continue
        end
        for ((pt, _), p) in tenant_pipelines
            pt == etid && add_whitelist_cidr!(p.actuator, ecidr)
        end
    end

    control = ControlServer(cfg.daemon.socket_path)
    geoip = GeoIPResolver(; enabled=cfg.geoip.enabled, country_db_path=cfg.geoip.country_db_path, asn_db_path=cfg.geoip.asn_db_path)
    intel = intel_downloader === nothing ? ThreatIntelStore(cfg.intel) : ThreatIntelStore(cfg.intel; downloader=intel_downloader)
    update_intel_entries!(metrics, feed_entry_counts(intel))
    on_alert_metric = (ch, st) -> record_alert_metric!(metrics, ch, st)
    alerts = alert_http_post === nothing ? AlertManager(cfg.alerts; on_metric=on_alert_metric) : AlertManager(cfg.alerts; http_post=alert_http_post, on_metric=on_alert_metric)

    audit = AuditLogger(storage, cfg.enterprise; on_metric = () -> record_audit_metric!(metrics))
    plugins = if plugin_http_get !== nothing && plugin_http_post !== nothing
        PluginManager(cfg.plugins; http_get=plugin_http_get, http_post=plugin_http_post)
    elseif plugin_http_get !== nothing
        PluginManager(cfg.plugins; http_get=plugin_http_get)
    elseif plugin_http_post !== nothing
        PluginManager(cfg.plugins; http_post=plugin_http_post)
    else
        PluginManager(cfg.plugins)
    end
    if cfg.plugins.enabled
        loaded = load_plugins!(plugins)
        update_plugins_gauge!(metrics, length(loaded))
    end

    d_ref = Ref{Union{MLBanDaemon,Nothing}}(nothing)
    on_cl_metric = (k, st) -> record_cluster_metric!(metrics, k, st)
    status_prov = () -> d_ref[] === nothing ? Dict{String,Any}() : handle_control_command!(d_ref[]::MLBanDaemon, Dict{String,Any}("cmd" => "status"))
    on_pol = pol -> d_ref[] === nothing ? false : _apply_cluster_policy!(d_ref[]::MLBanDaemon, pol)

    cluster = if cluster_http_post === nothing
        ClusterManager(cfg.cluster, storage; status_provider=status_prov, on_policy=on_pol, on_metric=on_cl_metric)
    else
        ClusterManager(cfg.cluster, storage; http_post=cluster_http_post, status_provider=status_prov, on_policy=on_pol, on_metric=on_cl_metric)
    end

    cluster_mount = (cfg.cluster.enabled && cfg.cluster.role === :collector) ?
        ((m, p, h, b) -> handle_cluster_http_request!(cluster, m, p, h, b)) : nothing

    rest = RestRouter(
        cfg.enterprise, cfg.webui, audit;
        overview_fn = tid -> begin
            dm = d_ref[]::MLBanDaemon
            st = handle_control_command!(dm, Dict{String,Any}("cmd" => "status", "tenant" => tid))
            tfilt = tid == "*" ? nothing : tid
            st["observability"] = fetch_observability_summary(dm.storage; tenant_id=tfilt)
            st
        end,
        decisions_fn = (svc_s, nid, act, tid, lim, off) -> begin
            dm = d_ref[]::MLBanDaemon
            svc_sym = isempty(strip(svc_s)) ? nothing : Symbol(lowercase(strip(svc_s)))
            tfilt = tid == "*" ? nothing : tid
            rows = fetch_recent_decisions(dm.storage; service=svc_sym, node_id=nid, action=act, tenant_id=tfilt, limit=lim, offset=off)
            tot = count_decisions(dm.storage; service=svc_sym, node_id=nid, action=act, tenant_id=tfilt)
            (rows, tot)
        end,
        timeseries_fn = (win, bsec, svc_s, tid) -> begin
            dm = d_ref[]::MLBanDaemon
            svc_sym = isempty(strip(svc_s)) ? nothing : Symbol(lowercase(strip(svc_s)))
            tfilt = tid == "*" ? nothing : tid
            fetch_decisions_timeseries(dm.storage; window_sec=win, bucket_sec=bsec, service=svc_sym, tenant_id=tfilt)
        end,
        analytics_fn = (win, tid) -> begin
            dm = d_ref[]::MLBanDaemon
            tfilt = tid == "*" ? nothing : tid
            bsec = win <= 3600.0 ? 60.0 : (win <= 86400.0 ? 300.0 : 3600.0)
            Dict{String,Any}(
                "summary" => fetch_observability_summary(dm.storage; window_sec=win, tenant_id=tfilt),
                "score_histogram" => fetch_score_histogram(dm.storage; window_sec=win, tenant_id=tfilt),
                "timeseries" => fetch_decisions_timeseries(dm.storage; window_sec=win, bucket_sec=bsec, tenant_id=tfilt),
            )
        end,
        explain_fn = (ip, svc_s, tid) -> handle_control_command!(d_ref[]::MLBanDaemon, Dict{String,Any}("cmd" => "explain", "ip" => ip, "service" => svc_s, "tenant" => tid)),
        nodes_fn = () -> fetch_cluster_nodes(storage),
        bans_list_fn = (tid, svc_s) -> begin
            dm = d_ref[]::MLBanDaemon
            out = Dict{String,Any}[]
            svc_filt = isempty(strip(svc_s)) ? nothing : Symbol(lowercase(strip(svc_s)))
            for ((pt, ps), p) in dm.tenant_pipelines
                (tid != "*" && pt != tid) && continue
                (svc_filt !== nothing && ps !== svc_filt) && continue
                for b in active_bans_list(p.actuator)
                    b["tenant_id"] = pt
                    b["service"] = String(ps)
                    push!(out, b)
                end
            end
            out
        end,
        ban_fn = (obj, tid) -> begin
            dm = d_ref[]::MLBanDaemon
            handle_control_command!(dm, Dict{String,Any}(
                "cmd" => "ban",
                "ip" => string(get(obj, "ip", "")),
                "service" => string(get(obj, "service", "http")),
                "tenant" => tid,
                "global" => Bool(get(obj, "global", false)),
            ))
        end,
        unban_fn = (ip, svc_s, tid, is_glob) -> begin
            dm = d_ref[]::MLBanDaemon
            handle_control_command!(dm, Dict{String,Any}(
                "cmd" => "unban",
                "ip" => ip,
                "service" => svc_s,
                "tenant" => tid,
                "global" => is_glob,
            ))
        end,
        retrain_fn = (svc_s, tid, force) -> begin
            dm = d_ref[]::MLBanDaemon
            handle_control_command!(dm, Dict{String,Any}(
                "cmd" => "retrain",
                "service" => svc_s,
                "tenant" => tid,
                "force" => force,
            ))
        end,
        whitelists_list_fn = tid -> fetch_whitelist_entries(storage; tenant_id=tid),
        whitelist_add_fn = (tid, cidr_s, comment) -> begin
            dm = d_ref[]::MLBanDaemon
            cidr_obj = try
                CIDRRange(cidr_s)
            catch e
                return Dict{String,Any}("ok" => false, "error" => "invalid_cidr: $(sprint(showerror, e))")
            end
            eid = add_whitelist_entry!(dm.storage, tid, cidr_s; comment=comment)
            for ((pt, _), p) in dm.tenant_pipelines
                pt == tid && add_whitelist_cidr!(p.actuator, cidr_obj)
            end
            Dict{String,Any}("ok" => true, "id" => eid, "tenant_id" => tid, "cidr" => cidr_s)
        end,
        whitelist_del_fn = (eid, tid) -> begin
            dm = d_ref[]::MLBanDaemon
            removed = delete_whitelist_entry!(dm.storage, eid; tenant_id=tid)
            removed === nothing && return Dict{String,Any}("ok" => false, "error" => "whitelist_entry_not_found")
            rtid, rcidr = removed
            try
                cobj = CIDRRange(rcidr)
                for ((pt, _), p) in dm.tenant_pipelines
                    pt == rtid && remove_whitelist_cidr!(p.actuator, cobj)
                end
            catch
            end
            Dict{String,Any}("ok" => true, "deleted_id" => eid, "tenant_id" => rtid, "cidr" => rcidr)
        end,
        tenants_list_fn = scope -> fetch_tenants(storage; tenant_id=scope),
        tenant_create_fn = obj -> begin
            tid = lowercase(strip(string(get(obj, "id", ""))))
            if !occursin(r"^[a-z0-9][a-z0-9_-]{0,63}$", tid)
                return Dict{String,Any}("ok" => false, "error" => "invalid_tenant_id")
            end
            dname = strip(string(get(obj, "display_name", tid)))
            upsert_tenant!(storage, tid, dname; enabled=Bool(get(obj, "enabled", true)))
            Dict{String,Any}("ok" => true, "id" => tid, "display_name" => dname)
        end,
        tenant_delete_fn = tid -> begin
            ok = delete_tenant!(storage, tid)
            ok ? Dict{String,Any}("ok" => true, "deleted" => tid) :
                 Dict{String,Any}("ok" => false, "error" => tid == DEFAULT_TENANT ? "cannot_delete_default_tenant" : "tenant_not_found")
        end,
        plugins_list_fn = () -> list_plugins(plugins),
        plugins_reload_fn = () -> begin
            ld = reload_plugins!(plugins)
            update_plugins_gauge!(metrics, length(ld))
            Dict{String,Any}("ok" => true, "count" => length(ld), "plugins" => list_plugins(plugins))
        end,
        plugins_toggle_fn = (name, en) -> begin
            ok, msg = set_plugin_enabled!(plugins, name, en)
            Dict{String,Any}("ok" => ok, "name" => name, "message" => msg)
        end,
        on_metric = code -> record_rest_metric!(metrics, code),
    )

    webui = WebUIServer(
        cfg.webui;
        cluster_fn = cluster_mount,
        rest_fn = (m, p, params, hdrs, body, rip) -> handle_rest_request!(rest, m, p, params, hdrs, body, rip),
    )

    d = MLBanDaemon(cfg, svcs, pipelines, tenant_pipelines, storage, control, metrics, geoip, intel, alerts, cluster, audit, plugins, rest, webui, Ref(false), Task[], 0.0)
    d_ref[] = d
    return d
end

function _apply_cluster_policy!(d::MLBanDaemon, pol::AbstractDict)::Bool
    kind = lowercase(strip(string(get(pol, "kind", ""))))
    svc_sym = Symbol(lowercase(strip(string(get(pol, "service", "")))))
    ip_raw = strip(string(get(pol, "ip", "")))
    canon_ip = canonicalize_ip(ip_raw)
    canon_ip === nothing && return false
    pipe = get(d.pipelines, svc_sym, nothing)
    pipe === nothing && return false

    now_ts = time()
    if kind == "global_ban"
        fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
        sc = Float32(get(pol, "score", 0.96))
        rsn = string(get(pol, "reason", "cluster_global_ban"))
        origin = string(get(pol, "origin_node", "collector"))
        dec = Decision(svc_sym, canon_ip, now_ts, sc, NaN32, sc, pipe.cfg.ml.ban_threshold, :ban, rsn, fv, ZERO_ROBUST, :cluster, "", UInt32(0), "", NaN32, origin)
        on_be = ev_sym -> record_backend_metric!(pipe.metrics, ev_sym)
        final_dec = execute_ban!(pipe.actuator, dec; on_backend_event=on_be)
        if final_dec.action in (:ban, :dry_ban)
            record_member_ban!(pipe.metrics, :cluster)
            record_decision!(d.storage, final_dec; node_id=origin)
            return true
        end
        return false
    elseif kind == "global_unban"
        ok, _ = execute_unban!(pipe.actuator, canon_ip; invoke_fail2ban=true, now_ts=now_ts)
        if ok
            record_unban_metric!(pipe.metrics, :admin)
            record_feedback_for_ip!(d.storage, svc_sym, canon_ip, 0, "cluster_unban"; now_ts=now_ts, node_id=string(get(pol, "origin_node", "collector")))
        end
        return ok
    end
    return false
end

function _model_snapshot_path(d::MLBanDaemon, svc::Symbol; tenant_id::AbstractString=DEFAULT_TENANT)::String
    tid = isempty(strip(tenant_id)) ? DEFAULT_TENANT : lowercase(strip(String(tenant_id)))
    mfile = tid == DEFAULT_TENANT ? "hybrid_$(svc).jls" : "hybrid_$(tid)_$(svc).jls"
    return joinpath(d.cfg.daemon.model_dir, mfile)
end

@inline function _event_ip_ts(ev::ServiceEvent)::Tuple{String,Float64}
    return (ev.ip, ev.timestamp)
end

function _resolve_pipeline(d::MLBanDaemon, tenant_id::AbstractString, service::Symbol)::Union{ServicePipeline,Nothing}
    tid = isempty(strip(tenant_id)) || strip(tenant_id) == "*" ? DEFAULT_TENANT : lowercase(strip(String(tenant_id)))
    return get(d.tenant_pipelines, (tid, service), nothing)
end

"""
Process a single raw log line through a specific `(tenant_id, service)` pipeline
(`Parser` [+ parser plugins] -> `Features` -> `HybridEngine` -> `Actuator` [+ actuator plugins] -> `SQLite`).
"""
function process_log_line!(
    d::MLBanDaemon,
    service::Symbol,
    line::AbstractString;
    tenant_id::AbstractString=DEFAULT_TENANT,
)::Union{Decision,Nothing}
    pipe = _resolve_pipeline(d, tenant_id, service)
    pipe === nothing && return nothing

    ev, ignored = parse_service_line(line; format=pipe.cfg.format)
    if ev === nothing && !ignored
        pev = run_parser_plugins(d.plugins, service, line)
        pev !== nothing && (ev = pev)
    end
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
    penrich = run_enricher_plugins(d.plugins, service, ip, is_bad)
    if penrich.score_boost > 0.0f0 || penrich.force_ban || !isempty(penrich.tags)
        feeds = vcat(intel_ctx.feeds, penrich.tags)
        boost = clamp(intel_ctx.score_boost + penrich.score_boost, 0.0f0, 1.0f0)
        fban = intel_ctx.force_ban || penrich.force_ban
        pmem = fban ? (intel_ctx.policy_member === :none ? :intel : intel_ctx.policy_member) : intel_ctx.policy_member
        preason = isempty(intel_ctx.policy_reason) ? "plugin_enricher($(join(penrich.tags, ",")))" : intel_ctx.policy_reason
        intel_ctx = IPIntelContext(intel_ctx.country, intel_ctx.asn, intel_ctx.as_org, feeds, boost, fban, pmem, preason)
    end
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
    fv, rs, ss, flash, seq_len = lock(pipe.lock) do
        f, r = extract_all(pipe.windows, ip, ts)
        s = subnet_signals(pipe.subnets, ip, ts)
        fc = is_flash_crowd(
            pipe.windows.global_baseline,
            active_ip_count(pipe.windows);
            rate_multiplier=pipe.cfg.ml.flash_crowd_rate_multiplier,
        )
        sl = (pipe.cfg.ensemble.enabled && pipe.cfg.ensemble.seq_enabled) ?
            extract_event_sequence!(pipe.seq_buf, pipe.windows, ip, ts, pipe.cfg.ensemble.seq_len) : 0
        (f, r, s, fc, sl)
    end
    if fv === nothing
        intel_ctx.force_ban || return nothing
        fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
        rs = ZERO_ROBUST
    end

    dec_raw = evaluate_ip!(
        pipe.engine, ip, fv, ts;
        flash_crowd=flash, robust=rs, subnet=ss, intel=intel_ctx,
        seq_buf=seq_len >= 4 ? pipe.seq_buf : nothing,
        seq_len=seq_len,
    )
    dec = pipe.tenant_id == DEFAULT_TENANT ? dec_raw : Decision(
        dec_raw.service, dec_raw.ip, dec_raw.timestamp, dec_raw.score_if, dec_raw.score_sup,
        dec_raw.score_final, dec_raw.threshold_used, dec_raw.action, dec_raw.reason,
        dec_raw.features, dec_raw.robust, dec_raw.member, dec_raw.country, dec_raw.asn,
        dec_raw.intel_feeds, dec_raw.score_seq, d.cfg.cluster.node_id, pipe.tenant_id,
    )
    eval_dur = (time_ns() - t0_ns) * 1e-9
    if dec.reason == "warming_up_outlier_skipped"
        inc_metric!(pipe.metrics.warmup_outliers_rejected)
    end

    if dec.action === :ban
        record_member_ban!(pipe.metrics, dec.member)
        seq_json = seq_len >= 4 ? encode_seq_json(pipe.seq_buf, seq_len) : ""
        cidr = (dec.member === :subnet && should_ban_subnet_cidr(ss, pipe.cfg.ensemble)) ? subnet_cidr_for(ip) : nothing
        jitter = (d.running[] && pipe.cfg.ensemble.enabled && !intel_ctx.force_ban) ? Float64(pipe.cfg.ensemble.ban_jitter_sec) : 0.0
        on_be = ev_sym -> record_backend_metric!(pipe.metrics, ev_sym)
        if jitter > 0.0
            delay = rand() * jitter
            @async begin
                sleep(delay)
                final_dec = execute_ban!(pipe.actuator, dec; subnet_cidr=cidr, on_backend_event=on_be)
                record_eval_metric!(pipe.metrics, final_dec.action, eval_dur, final_dec.score_final)
                if final_dec.action in (:ban, :dry_ban, :circuit_break)
                    record_decision!(d.storage, final_dec; seq_json=seq_json, node_id=d.cfg.cluster.node_id, tenant_id=pipe.tenant_id)
                    enqueue_cluster_decision!(d.cluster, final_dec; seq_json=seq_json)
                    enqueue_alert!(d.alerts, AlertEvent(final_dec, pipe.cfg.actuator.jail_name))
                    run_actuator_plugins(d.plugins, :ban, final_dec)
                end
            end
            return dec
        else
            final_dec = execute_ban!(pipe.actuator, dec; subnet_cidr=cidr, on_backend_event=on_be)
            record_eval_metric!(pipe.metrics, final_dec.action, eval_dur, final_dec.score_final)
            if final_dec.action in (:ban, :dry_ban, :circuit_break)
                record_decision!(d.storage, final_dec; seq_json=seq_json, node_id=d.cfg.cluster.node_id, tenant_id=pipe.tenant_id)
                enqueue_cluster_decision!(d.cluster, final_dec; seq_json=seq_json)
                enqueue_alert!(d.alerts, AlertEvent(final_dec, pipe.cfg.actuator.jail_name))
                run_actuator_plugins(d.plugins, :ban, final_dec)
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
    fb_seqs = fetch_feedback_sequences(d.storage, pipe.name; max_per_ip=pipe.cfg.ml.poison_feedback_per_ip_cap)
    canary = fetch_attack_canary(d.storage, pipe.name; limit=256)
    metrics = retrain_hybrid!(pipe.engine, rows; canary=canary, feedback_seqs=fb_seqs, force=force)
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

function sync_crowdsec_unbans!(d::MLBanDaemon; now_ts::Float64=time())::Dict{Symbol,Int}
    recorded = Dict{Symbol,Int}()
    for svc in d.service_order
        pipe = d.pipelines[svc]
        mode = pipe.cfg.actuator.mode
        ((mode === :crowdsec || mode === :both) && pipe.cfg.actuator.crowdsec.sync_external_unbans) || continue
        unbanned_ips = reconcile_crowdsec_unbans!(pipe.actuator, svc, now_ts)
        isempty(unbanned_ips) && continue
        n_svc = 0
        for canon_ip in unbanned_ips
            record_unban_metric!(pipe.metrics, :crowdsec_sync)
            fallback_fv = lock(pipe.lock) do
                extract_features(pipe.windows, canon_ip, now_ts)
            end
            n_fb = record_feedback_for_ip!(d.storage, svc, canon_ip, 0, "crowdsec_unban"; fallback_fv=fallback_fv, now_ts=now_ts)
            n_svc += n_fb
            @info "Detected external CrowdSec unban; recorded FP feedback and granted immunity" service=svc ip=canon_ip feedback_rows=n_fb
        end
        recorded[svc] = n_svc
    end
    return recorded
end

function _pipeline_status_dict(d::MLBanDaemon, pipe::ServicePipeline)::Dict{String,Any}
    fb = feedback_counts(d.storage; service=pipe.name)
    bstats = normal_buffer_stats(pipe.engine)
    cs_tracked = lock(() -> length(pipe.actuator.crowdsec_tracked), pipe.actuator.lock)
    seq_active, seq_arch = lock(pipe.engine.lock) do
        sm = pipe.engine.seq_model
        (sm !== nothing, sm === nothing ? nothing : String(sm.arch))
    end
    return Dict{String,Any}(
        "service" => String(pipe.name),
        "jail_name" => pipe.cfg.actuator.jail_name,
        "actuator_mode" => String(pipe.cfg.actuator.mode),
        "engine_mode" => String(engine_mode(pipe.engine)),
        "sequence_active" => seq_active,
        "sequence_arch" => seq_arch,
        "lines_processed" => pipe.lines_processed,
        "ignored_lines" => pipe.ignored_lines,
        "parse_errors" => pipe.parse_errors,
        "active_ips" => lock(() -> active_ip_count(pipe.windows), pipe.lock),
        "tracked_subnets" => lock(() -> tracked_subnet_count(pipe.subnets), pipe.lock),
        "active_bans" => active_ban_count(pipe.actuator),
        "total_bans" => pipe.actuator.total_bans,
        "total_dry_bans" => pipe.actuator.total_dry_bans,
        "total_circuit_breaks" => pipe.actuator.total_circuit_breaks,
        "total_f2b_errors" => pipe.actuator.total_f2b_errors,
        "total_crowdsec_bans" => pipe.actuator.total_crowdsec_bans,
        "total_crowdsec_captchas" => pipe.actuator.total_crowdsec_captchas,
        "total_crowdsec_errors" => pipe.actuator.total_crowdsec_errors,
        "crowdsec_tracked" => cs_tracked,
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
    w_count, last_seen, fv, rs, ss, flash, seq_len = lock(pipe.lock) do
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
        sl = (pipe.cfg.ensemble.enabled && pipe.cfg.ensemble.seq_enabled) ?
            extract_event_sequence!(pipe.seq_buf, pipe.windows, canon_ip, ref_ts, pipe.cfg.ensemble.seq_len) : 0
        (wc, ls, f, r, s, fc, sl)
    end

    live_eval = fv === nothing ? nothing : inspect_ip(
        pipe.engine, canon_ip, fv;
        flash_crowd=flash, robust=rs, subnet=ss, intel=intel,
        seq_buf=seq_len >= 4 ? pipe.seq_buf : nothing,
        seq_len=seq_len,
    )
    rtau = pipe.cfg.ensemble.robust_tau
    rnames = if pipe.name === :ssh
        ("fails_long", "distinct_failed_users_long", "invalid_users_long", "fails_per_min_long")
    elseif pipe.name === :smtp
        ("sasl_fails_long", "distinct_failed_accts_long", "rcpt_5xx_long", "fails_per_min_long")
    elseif pipe.name === :ftp
        ("ftp_fails_long", "distinct_failed_users_long", "invalid_or_abuse_long", "fails_per_min_long")
    elseif pipe.name === :vpn
        ("vpn_fails_long", "distinct_failed_peers_long", "mac_or_auth_fails_long", "fails_per_min_long")
    else
        ("err_4xx_long", "distinct_404_long", "err_5xx_slow_long", "bad_per_min_long")
    end

    hist = fetch_ip_history(d.storage, canon_ip; service=pipe.name, tenant_id=pipe.tenant_id, limit=10)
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
        tot_cs_bans = 0
        tot_cs_captchas = 0
        tot_cs_err = 0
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
            tot_cs_bans += pdict["total_crowdsec_bans"]
            tot_cs_captchas += pdict["total_crowdsec_captchas"]
            tot_cs_err += pdict["total_crowdsec_errors"]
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
            "total_crowdsec_bans" => tot_cs_bans,
            "total_crowdsec_captchas" => tot_cs_captchas,
            "total_crowdsec_errors" => tot_cs_err,
            "feedback_tp" => tot_tp,
            "feedback_fp" => tot_fp,
            "cluster" => cluster_status_dict(d.cluster),
            "services" => svc_map,
        )
    elseif cmd == "unban"
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return Dict{String,Any}("ok" => false, "error" => "missing 'ip'")
        canon_ip = canonicalize_ip(ip)
        canon_ip === nothing && return Dict{String,Any}("ok" => false, "error" => "invalid IP address: $ip")

        tid = lowercase(strip(string(get(req, "tenant", DEFAULT_TENANT))))
        (isempty(tid) || tid == "*") && (tid = DEFAULT_TENANT)
        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        now_ts = Float64(get(req, "now_ts", time()))

        avail_svcs = tid == DEFAULT_TENANT ? d.service_order : Symbol[s for ((t, s), _) in d.tenant_pipelines if t == tid]
        target_svcs = if svc_filter !== nothing
            [svc_filter]
        else
            active_hits = Symbol[s for s in avail_svcs if haskey(d.tenant_pipelines, (tid, s)) && is_currently_banned(d.tenant_pipelines[(tid, s)].actuator, canon_ip, now_ts)]
            db_hits = Symbol[s for s in services_with_decisions(d.storage, canon_ip; tenant_id=tid) if haskey(d.tenant_pipelines, (tid, s))]
            combined = unique(vcat(active_hits, db_hits))
            isempty(combined) ? copy(avail_svcs) : combined
        end

        total_fb = 0
        unbanned_svcs = String[]
        msgs = String[]
        for s in target_svcs
            pipe = get(d.tenant_pipelines, (tid, s), nothing)
            pipe === nothing && continue
            ok, msg = execute_unban!(pipe.actuator, canon_ip; invoke_fail2ban=true, now_ts=now_ts)
            if ok
                record_unban_metric!(pipe.metrics, :admin)
                push!(unbanned_svcs, String(s))
                push!(msgs, "$(s): $(msg)")
                fallback_fv = lock(pipe.lock) do
                    extract_features(pipe.windows, canon_ip, now_ts)
                end
                total_fb += record_feedback_for_ip!(d.storage, s, canon_ip, 0, "admin_unban"; fallback_fv=fallback_fv, now_ts=now_ts, node_id=d.cfg.cluster.node_id, tenant_id=tid)
                enqueue_cluster_feedback!(d.cluster, s, canon_ip, 0, "admin_unban", fallback_fv; now_ts=now_ts)
                if Bool(get(req, "global", false)) && d.cfg.cluster.enabled && d.cfg.cluster.role === :collector
                    publish_global_policy!(d.cluster, "global_unban", s, canon_ip, 0.0, "collector_admin_unban"; now_ts=now_ts)
                end
            end
        end

        return Dict{String,Any}(
            "ok" => true,
            "tenant_id" => tid,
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
        tid = lowercase(strip(string(get(req, "tenant", DEFAULT_TENANT))))
        (isempty(tid) || tid == "*") && (tid = DEFAULT_TENANT)
        pipe = get(d.tenant_pipelines, (tid, svc_sym::Symbol), nothing)
        pipe === nothing && return Dict{String,Any}("ok" => false, "error" => "unknown tenant/service: $(tid)/$(svc_sym)")
        now_ts = Float64(get(req, "now_ts", time()))

        fv = lock(pipe.lock) do
            something(extract_features(pipe.windows, canon_ip, now_ts), ntuple(_ -> 0.0f0, NUM_FEATURES))
        end
        dec = Decision(pipe.name, canon_ip, now_ts, 1.0f0, 1.0f0, 1.0f0, pipe.cfg.ml.ban_threshold, :ban, "manual_admin_ban", fv, ZERO_ROBUST, :manual, "", UInt32(0), "", NaN32, d.cfg.cluster.node_id, tid)
        final_dec = execute_ban!(pipe.actuator, dec; force=true, on_backend_event = ev_sym -> record_backend_metric!(pipe.metrics, ev_sym))
        record_member_ban!(pipe.metrics, :manual)
        purge_ip!(pipe.engine, canon_ip)
        did = record_decision!(d.storage, final_dec; node_id=d.cfg.cluster.node_id, tenant_id=tid)
        record_feedback_for_ip!(d.storage, pipe.name, canon_ip, 1, "admin_ban"; fallback_fv=fv, max_decisions=1, now_ts=now_ts, node_id=d.cfg.cluster.node_id, tenant_id=tid)
        enqueue_cluster_decision!(d.cluster, final_dec)
        enqueue_cluster_feedback!(d.cluster, pipe.name, canon_ip, 1, "admin_ban", fv; now_ts=now_ts)
        run_actuator_plugins(d.plugins, :ban, final_dec)
        record_audit!(d.audit, "cli", :admin, "ban", "bans", canon_ip, "ok"; tenant_id=tid, details=Dict("service" => String(pipe.name)))
        if Bool(get(req, "global", false)) && d.cfg.cluster.enabled && d.cfg.cluster.role === :collector
            publish_global_policy!(d.cluster, "global_ban", pipe.name, canon_ip, 1.0, "collector_manual_ban"; now_ts=now_ts)
        end
        return Dict{String,Any}(
            "ok" => true,
            "tenant_id" => tid,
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

        tid = lowercase(strip(string(get(req, "tenant", DEFAULT_TENANT))))
        (isempty(tid) || tid == "*") && (tid = DEFAULT_TENANT)
        intel_ctx = evaluate_intel(d.geoip, d.intel, canon_ip; is_bad_event=false)
        avail_svcs = tid == DEFAULT_TENANT ? d.service_order : Symbol[s for ((t, s), _) in d.tenant_pipelines if t == tid]
        target_svcs = svc_filter === nothing ? avail_svcs : [svc_filter]
        svc_reports = Dict{String,Any}()
        for s in target_svcs
            pipe = get(d.tenant_pipelines, (tid, s), nothing)
            pipe === nothing && continue
            svc_reports[String(s)] = _explain_service_ip(d, pipe, canon_ip, intel_ctx, now_ts)
        end

        return Dict{String,Any}(
            "ok" => true,
            "tenant_id" => tid,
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
    elseif cmd == "cluster-status"
        st = cluster_status_dict(d.cluster)
        st["ok"] = true
        return st
    elseif cmd == "tenants"
        return Dict{String,Any}("ok" => true, "tenants" => fetch_tenants(d.storage))
    elseif cmd == "plugins"
        return Dict{String,Any}("ok" => true, "plugins" => list_plugins(d.plugins))
    elseif cmd == "plugins-reload"
        ld = reload_plugins!(d.plugins)
        update_plugins_gauge!(d.metrics, length(ld))
        record_audit!(d.audit, "cli", :admin, "plugins_reload", "plugins", "all", "ok")
        return Dict{String,Any}("ok" => true, "count" => length(ld), "plugins" => list_plugins(d.plugins))
    elseif cmd == "audit-verify"
        return verify_audit_chain(d.audit)
    elseif cmd == "audit-recent"
        lim = clamp(Int(get(req, "limit", 20)), 1, 500)
        tid = strip(string(get(req, "tenant", "")))
        tfilt = (isempty(tid) || tid == "*") ? nothing : tid
        return Dict{String,Any}("ok" => true, "entries" => fetch_audit_entries(d.audit; tenant_id=tfilt, limit=lim))
    elseif cmd == "crowdsec-status"
        ok_s, svc_filter, err_s = _resolve_service_arg(d, get(req, "service", nothing); allow_all=true)
        !ok_s && return Dict{String,Any}("ok" => false, "error" => err_s)
        target_svcs = svc_filter === nothing ? d.service_order : [svc_filter]
        auth_cache = Dict{Tuple{String,String,String},Dict{String,Any}}()
        svc_out = Dict{String,Any}()
        all_ok = true
        for s in target_svcs
            pipe = d.pipelines[s]
            creds = resolve_crowdsec_credentials(pipe.cfg.actuator.crowdsec)
            cache_key = (creds.url, creds.machine_id, creds.password)
            lapi_st = get!(auth_cache, cache_key) do
                check_lapi_status!(pipe.actuator.crowdsec)
            end
            lapi_ok = get(lapi_st, "ok", false) == true
            all_ok &= lapi_ok
            svc_out[String(s)] = Dict{String,Any}(
                "actuator_mode" => String(pipe.cfg.actuator.mode),
                "scenario" => "$(pipe.cfg.actuator.crowdsec.scenario_prefix)/$(s)",
                "decision_type" => pipe.cfg.actuator.crowdsec.decision_type,
                "captcha_escalate_score" => Float64(pipe.cfg.actuator.crowdsec.captcha_escalate_score),
                "origin" => pipe.cfg.actuator.crowdsec.origin,
                "sync_external_unbans" => pipe.cfg.actuator.crowdsec.sync_external_unbans,
                "tracked_decisions" => lock(() -> length(pipe.actuator.crowdsec_tracked), pipe.actuator.lock),
                "lapi" => lapi_st,
            )
        end
        return Dict{String,Any}("ok" => all_ok, "services" => svc_out)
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
    start_webui_server!(d.webui)
    share_collector_port = d.cfg.webui.enabled && d.cfg.cluster.enabled && d.cfg.cluster.role === :collector &&
        d.cfg.webui.host == d.cfg.cluster.bind_host && d.cfg.webui.port == d.cfg.cluster.bind_port
    start_cluster!(d.cluster; start_http_server=!share_collector_port)

    if d.cfg.intel.enabled && !isempty(d.cfg.intel.feeds)
        intel_init = @async begin
            counts = load_intel_feeds!(d.intel; allow_network=true)
            update_intel_entries!(d.metrics, counts)
        end
        push!(d.tasks, intel_init)
    end

    for ((tid, svc), pipe) in d.tenant_pipelines
        for ft in pipe.file_tailers
            tsk = @async tail_loop!(ft, line -> process_log_line!(d, svc, line; tenant_id=tid), d.running)
            push!(d.tasks, tsk)
        end
        if pipe.journal_tailer !== nothing
            jt = pipe.journal_tailer
            tsk = @async journal_loop!(jt, line -> process_log_line!(d, svc, line; tenant_id=tid), d.running)
            push!(d.tasks, tsk)
        end
    end

    min_retrain_min = isempty(d.service_order) ? 60 : minimum(d.pipelines[s].cfg.ml.retrain_interval_minutes for s in d.service_order)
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
            try
                sync_crowdsec_unbans!(d; now_ts=now_ts)
            catch e
                @warn "Periodic CrowdSec unban sync failed" exception=e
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
    stop_webui_server!(d.webui)
    stop_cluster!(d.cluster)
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
