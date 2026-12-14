module Config

using TOML
using ..Types: CIDRRange, SUPPORTED_SERVICES
using ..ThreatIntel: IntelFeedSource, IntelPolicyConfig, default_intel_policy
using ..Alerts: TelegramConfig, WebhookConfig, AlertsConfig, default_alerts_config

export MLBanConfig, ServiceConfig, WindowsConfig, MLConfig, ActuatorConfig, EnsembleConfig,
       DaemonConfig, MetricsConfig, GeoIPConfig, IntelFeedSource, IntelPolicyConfig,
       TelegramConfig, WebhookConfig, AlertsConfig,
       load_config, default_config, default_service_config, default_ensemble_config,
       default_metrics_config, default_geoip_config, default_intel_policy, default_alerts_config,
       enabled_services

struct WindowsConfig
    short_window_sec::Float64
    medium_window_sec::Float64
    long_window_sec::Float64
    ip_ttl_sec::Float64
    eval_cooldown_sec::Float64
    max_events_per_ip::Int
end

struct MLConfig
    ban_threshold::Float32
    min_requests_to_score::Int
    min_feedback_for_supervised::Int
    if_n_trees::Int
    if_sample_size::Int
    if_contamination::Float32
    warmup_samples::Int
    retrain_interval_minutes::Int
    fp_sample_weight::Float32
    flash_crowd_rate_multiplier::Float32
    flash_crowd_threshold_boost::Float32
    # Anti-poisoning defense parameters
    poison_admit_score::Float32
    poison_per_ip_cap::Int
    poison_per_subnet_cap::Int
    normal_buffer_size::Int
    anchor_fraction::Float32
    retrain_trim_fraction::Float32
    max_retrain_drift::Float32
    canary_min_recall::Float32
    poison_feedback_per_ip_cap::Int
end

function MLConfig(
    ban_threshold::Float32,
    min_requests_to_score::Int,
    min_feedback_for_supervised::Int,
    if_n_trees::Int,
    if_sample_size::Int,
    if_contamination::Float32,
    warmup_samples::Int,
    retrain_interval_minutes::Int,
    fp_sample_weight::Float32,
    flash_crowd_rate_multiplier::Float32,
    flash_crowd_threshold_boost::Float32,
)
    return MLConfig(
        ban_threshold,
        min_requests_to_score,
        min_feedback_for_supervised,
        if_n_trees,
        if_sample_size,
        if_contamination,
        warmup_samples,
        retrain_interval_minutes,
        fp_sample_weight,
        flash_crowd_rate_multiplier,
        flash_crowd_threshold_boost,
        0.55f0,
        16,
        64,
        4096,
        0.25f0,
        0.02f0,
        1.5f0,
        0.90f0,
        8,
    )
end

struct ActuatorConfig
    mode::Symbol
    jail_name::String
    max_bans_per_minute::Int
    circuit_breaker_override_score::Float32
    ban_cooldown_sec::Float64
    unban_immunity_sec::Float64
    whitelist::Vector{CIDRRange}
    fail2ban_bantime_sec::Float64
end

struct EnsembleConfig
    enabled::Bool
    subspace_k::Int
    max_sup_suppression::Float32
    robust_threshold::Float32
    subnet_threshold::Float32
    vote_threshold::Float32
    vote_k::Int
    nat_guard_max_fails::Int
    early_eval_bad_events::Int
    threshold_jitter::Float32
    ban_jitter_sec::Float32
    max_subnets::Int
    subnet_ban_cidr::Bool
    subnet_ban_cidr_min_bad_ips::Int
    robust_tau::NTuple{4,Float32}
    subnet_tau_ips::Float32
    subnet_tau_events::Float32
end

function default_ensemble_config(service::Symbol)::EnsembleConfig
    if service === :ssh
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
        )
    elseif service === :smtp
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 8.0f0, 3.0f0), 8.0f0, 32.0f0,
        )
    elseif service === :ftp
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
        )
    else
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 5,
            0.015f0, 0.35f0, 65536, false, 12,
            (25.0f0, 18.0f0, 15.0f0, 12.0f0), 8.0f0, 60.0f0,
        )
    end
end

struct ServiceConfig
    name::Symbol
    enabled::Bool
    paths::Vector{String}
    journal_units::Vector{String}
    journal_cmd::Vector{String}
    format::Symbol
    poll_interval_ms::Int
    start_at_end::Bool
    windows::WindowsConfig
    ml::MLConfig
    actuator::ActuatorConfig
    ensemble::EnsembleConfig
end

function ServiceConfig(
    name::Symbol,
    enabled::Bool,
    paths::Vector{String},
    journal_units::Vector{String},
    journal_cmd::Vector{String},
    format::Symbol,
    poll_interval_ms::Int,
    start_at_end::Bool,
    windows::WindowsConfig,
    ml::MLConfig,
    actuator::ActuatorConfig,
)
    return ServiceConfig(
        name, enabled, paths, journal_units, journal_cmd, format,
        poll_interval_ms, start_at_end, windows, ml, actuator,
        default_ensemble_config(name),
    )
end

struct DaemonConfig
    socket_path::String
    db_path::String
    model_dir::String
    gc_interval_sec::Float64
end

struct MetricsConfig
    enabled::Bool
    host::String
    port::Int
    textfile_path::String
    collect_process::Bool
    collect_gc::Bool
end

function default_metrics_config(; enabled::Bool=false)::MetricsConfig
    return MetricsConfig(enabled, "127.0.0.1", 9108, "", true, true)
end

struct GeoIPConfig
    enabled::Bool
    country_db_path::String
    asn_db_path::String
end

function default_geoip_config(; enabled::Bool=false)::GeoIPConfig
    return GeoIPConfig(enabled, "", "")
end

struct MLBanConfig
    services::Dict{Symbol,ServiceConfig}
    daemon::DaemonConfig
    metrics::MetricsConfig
    geoip::GeoIPConfig
    intel::IntelPolicyConfig
    alerts::AlertsConfig
end

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig) =
    MLBanConfig(services, daemon, default_metrics_config(; enabled=false), default_geoip_config(), default_intel_policy(), default_alerts_config())

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig, metrics::MetricsConfig) =
    MLBanConfig(services, daemon, metrics, default_geoip_config(), default_intel_policy(), default_alerts_config())

function enabled_services(cfg::MLBanConfig)::Vector{Symbol}
    out = Symbol[]
    for svc in SUPPORTED_SERVICES
        if haskey(cfg.services, svc) && cfg.services[svc].enabled
            push!(out, svc)
        end
    end
    for (svc, sc) in cfg.services
        if sc.enabled && !(svc in out)
            push!(out, svc)
        end
    end
    return out
end

function default_service_config(service::Symbol; enabled::Bool=true)::ServiceConfig
    wl = [CIDRRange("127.0.0.1/8"), CIDRRange("::1/128")]
    if service === :http
        return ServiceConfig(
            :http,
            enabled,
            ["/var/log/nginx/access.log"],
            String[],
            String[],
            :auto,
            100,
            true,
            WindowsConfig(10.0, 60.0, 300.0, 600.0, 1.0, 512),
            MLConfig(0.92f0, 15, 50, 128, 256, 0.01f0, 200, 60, 2.5f0, 3.0f0, 0.05f0),
            ActuatorConfig(:dry_run, "mlban-http", 30, 0.98f0, 300.0, 3600.0, wl, 3600.0),
        )
    elseif service === :ssh
        return ServiceConfig(
            :ssh,
            enabled,
            ["/var/log/auth.log"],
            String[],
            String[],
            :syslog_ssh,
            100,
            true,
            WindowsConfig(30.0, 300.0, 900.0, 1800.0, 1.0, 256),
            MLConfig(0.90f0, 5, 40, 128, 256, 0.01f0, 100, 60, 2.5f0, 5.0f0, 0.04f0),
            ActuatorConfig(:dry_run, "mlban-ssh", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
        )
    elseif service === :smtp
        return ServiceConfig(
            :smtp,
            enabled,
            ["/var/log/mail.log"],
            String[],
            String[],
            :syslog_smtp,
            100,
            true,
            WindowsConfig(30.0, 300.0, 900.0, 1800.0, 1.0, 256),
            MLConfig(0.90f0, 6, 40, 128, 256, 0.01f0, 100, 60, 2.5f0, 5.0f0, 0.04f0),
            ActuatorConfig(:dry_run, "mlban-smtp", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
        )
    elseif service === :ftp
        return ServiceConfig(
            :ftp,
            enabled,
            ["/var/log/vsftpd.log"],
            String[],
            String[],
            :syslog_ftp,
            100,
            true,
            WindowsConfig(30.0, 300.0, 900.0, 1800.0, 1.0, 256),
            MLConfig(0.90f0, 5, 40, 128, 256, 0.01f0, 100, 60, 2.5f0, 5.0f0, 0.04f0),
            ActuatorConfig(:dry_run, "mlban-ftp", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
        )
    else
        throw(ArgumentError("Unsupported service: $service (expected one of $SUPPORTED_SERVICES)"))
    end
end

function default_config()::MLBanConfig
    services = Dict{Symbol,ServiceConfig}(
        :http => default_service_config(:http; enabled=true),
        :ssh  => default_service_config(:ssh; enabled=true),
        :smtp => default_service_config(:smtp; enabled=true),
        :ftp  => default_service_config(:ftp; enabled=false),
    )
    daemon = DaemonConfig("/tmp/mlban.sock", "data/mlban.sqlite", "data/models", 30.0)
    return MLBanConfig(services, daemon)
end

function _parse_mode(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low in ("dry-run", "dry_run") && return :dry_run
    low == "fail2ban" && return :fail2ban
    throw(ArgumentError("Unsupported actuator mode: $s (expected 'dry-run' or 'fail2ban')"))
end

function _parse_format(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low == "auto" && return :auto
    low == "combined" && return :combined
    low == "caddy_json" && return :caddy_json
    low == "syslog_ssh" && return :syslog_ssh
    low == "syslog_smtp" && return :syslog_smtp
    low == "syslog_ftp" && return :syslog_ftp
    low == "vsftpd" && return :vsftpd
    throw(ArgumentError("Unsupported log format: $s"))
end

function _parse_intel_mode(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low == "enrich" && return :enrich
    low == "hybrid" && return :hybrid
    low == "block" && return :block
    throw(ArgumentError("Unsupported intel mode: $s (expected 'enrich', 'hybrid', or 'block')"))
end

function _parse_webhook_format(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low == "json" && return :json
    low == "slack" && return :slack
    low == "discord" && return :discord
    throw(ArgumentError("Unsupported webhook format: $s (expected 'json', 'slack', or 'discord')"))
end

function _merge_windows(base::WindowsConfig, d::AbstractDict)::WindowsConfig
    w = WindowsConfig(
        Float64(get(d, "short_window_sec", base.short_window_sec)),
        Float64(get(d, "medium_window_sec", base.medium_window_sec)),
        Float64(get(d, "long_window_sec", base.long_window_sec)),
        Float64(get(d, "ip_ttl_sec", base.ip_ttl_sec)),
        Float64(get(d, "eval_cooldown_sec", base.eval_cooldown_sec)),
        Int(get(d, "max_events_per_ip", base.max_events_per_ip)),
    )
    w.short_window_sec > 0.0 || throw(ArgumentError("short_window_sec must be > 0"))
    w.medium_window_sec >= w.short_window_sec || throw(ArgumentError("medium_window_sec must be >= short_window_sec"))
    return w
end

function _merge_ml(base::MLConfig, d::AbstractDict)::MLConfig
    m = MLConfig(
        Float32(get(d, "ban_threshold", base.ban_threshold)),
        Int(get(d, "min_requests_to_score", base.min_requests_to_score)),
        Int(get(d, "min_feedback_for_supervised", base.min_feedback_for_supervised)),
        Int(get(d, "if_n_trees", base.if_n_trees)),
        Int(get(d, "if_sample_size", base.if_sample_size)),
        Float32(get(d, "if_contamination", base.if_contamination)),
        Int(get(d, "warmup_samples", base.warmup_samples)),
        Int(get(d, "retrain_interval_minutes", base.retrain_interval_minutes)),
        Float32(get(d, "fp_sample_weight", base.fp_sample_weight)),
        Float32(get(d, "flash_crowd_rate_multiplier", base.flash_crowd_rate_multiplier)),
        Float32(get(d, "flash_crowd_threshold_boost", base.flash_crowd_threshold_boost)),
        Float32(get(d, "poison_admit_score", base.poison_admit_score)),
        Int(get(d, "poison_per_ip_cap", base.poison_per_ip_cap)),
        Int(get(d, "poison_per_subnet_cap", base.poison_per_subnet_cap)),
        Int(get(d, "normal_buffer_size", base.normal_buffer_size)),
        Float32(get(d, "anchor_fraction", base.anchor_fraction)),
        Float32(get(d, "retrain_trim_fraction", base.retrain_trim_fraction)),
        Float32(get(d, "max_retrain_drift", base.max_retrain_drift)),
        Float32(get(d, "canary_min_recall", base.canary_min_recall)),
        Int(get(d, "poison_feedback_per_ip_cap", base.poison_feedback_per_ip_cap)),
    )
    (0.0f0 < m.ban_threshold <= 1.0f0) || throw(ArgumentError("ban_threshold must be in (0, 1], got $(m.ban_threshold)"))
    m.min_requests_to_score >= 2 || throw(ArgumentError("min_requests_to_score must be >= 2"))
    (0.0f0 < m.poison_admit_score < m.ban_threshold) || throw(ArgumentError("poison_admit_score must be in (0, ban_threshold), got $(m.poison_admit_score)"))
    m.poison_per_ip_cap >= 1 || throw(ArgumentError("poison_per_ip_cap must be >= 1"))
    m.poison_per_subnet_cap >= m.poison_per_ip_cap || throw(ArgumentError("poison_per_subnet_cap must be >= poison_per_ip_cap"))
    m.normal_buffer_size >= 16 || throw(ArgumentError("normal_buffer_size must be >= 16"))
    (0.0f0 <= m.anchor_fraction <= 0.5f0) || throw(ArgumentError("anchor_fraction must be in [0, 0.5]"))
    (0.0f0 <= m.retrain_trim_fraction < 0.25f0) || throw(ArgumentError("retrain_trim_fraction must be in [0, 0.25)"))
    m.max_retrain_drift > 0.0f0 || throw(ArgumentError("max_retrain_drift must be > 0"))
    (0.0f0 <= m.canary_min_recall <= 1.0f0) || throw(ArgumentError("canary_min_recall must be in [0, 1]"))
    m.poison_feedback_per_ip_cap >= 1 || throw(ArgumentError("poison_feedback_per_ip_cap must be >= 1"))
    return m
end

function _merge_actuator(base::ActuatorConfig, d::AbstractDict)::ActuatorConfig
    wl = if haskey(d, "whitelist")
        CIDRRange[CIDRRange(string(c)) for c in d["whitelist"]]
    else
        base.whitelist
    end
    mode = haskey(d, "mode") ? _parse_mode(string(d["mode"])) : base.mode
    max_bpm = Int(get(d, "max_bans_per_minute", base.max_bans_per_minute))
    max_bpm >= 1 || throw(ArgumentError("max_bans_per_minute must be >= 1, got $max_bpm"))
    bantime_sec = Float64(get(d, "fail2ban_bantime_sec", base.fail2ban_bantime_sec))
    bantime_sec > 0.0 || throw(ArgumentError("fail2ban_bantime_sec must be > 0, got $bantime_sec"))

    return ActuatorConfig(
        mode,
        string(get(d, "jail_name", base.jail_name)),
        max_bpm,
        Float32(get(d, "circuit_breaker_override_score", base.circuit_breaker_override_score)),
        Float64(get(d, "ban_cooldown_sec", base.ban_cooldown_sec)),
        Float64(get(d, "unban_immunity_sec", base.unban_immunity_sec)),
        wl,
        bantime_sec,
    )
end

function _merge_ensemble(base::EnsembleConfig, d::AbstractDict)::EnsembleConfig
    rt_raw = get(d, "robust_tau", nothing)
    rt = if rt_raw isa AbstractDict
        (
            Float32(get(rt_raw, "slot1", get(rt_raw, "fails_long", get(rt_raw, "err_4xx_long", base.robust_tau[1])))),
            Float32(get(rt_raw, "slot2", get(rt_raw, "distinct_failed_long", get(rt_raw, "distinct_404_long", base.robust_tau[2])))),
            Float32(get(rt_raw, "slot3", get(rt_raw, "invalid_long", get(rt_raw, "rcpt_5xx_long", get(rt_raw, "err_5xx_slow_long", base.robust_tau[3]))))),
            Float32(get(rt_raw, "slot4", get(rt_raw, "fails_per_min", get(rt_raw, "bad_per_min", base.robust_tau[4])))),
        )
    elseif rt_raw isa AbstractVector && length(rt_raw) == 4
        (Float32(rt_raw[1]), Float32(rt_raw[2]), Float32(rt_raw[3]), Float32(rt_raw[4]))
    else
        base.robust_tau
    end
    st_raw = get(d, "subnet_tau", nothing)
    st_ips = st_raw isa AbstractDict ? Float32(get(st_raw, "bad_ips", base.subnet_tau_ips)) : Float32(get(d, "subnet_tau_ips", base.subnet_tau_ips))
    st_ev  = st_raw isa AbstractDict ? Float32(get(st_raw, "bad_events", base.subnet_tau_events)) : Float32(get(d, "subnet_tau_events", base.subnet_tau_events))

    e = EnsembleConfig(
        Bool(get(d, "enabled", base.enabled)),
        Int(get(d, "subspace_k", base.subspace_k)),
        Float32(get(d, "max_sup_suppression", base.max_sup_suppression)),
        Float32(get(d, "robust_threshold", base.robust_threshold)),
        Float32(get(d, "subnet_threshold", base.subnet_threshold)),
        Float32(get(d, "vote_threshold", base.vote_threshold)),
        Int(get(d, "vote_k", base.vote_k)),
        Int(get(d, "nat_guard_max_fails", base.nat_guard_max_fails)),
        Int(get(d, "early_eval_bad_events", base.early_eval_bad_events)),
        Float32(get(d, "threshold_jitter", base.threshold_jitter)),
        Float32(get(d, "ban_jitter_sec", base.ban_jitter_sec)),
        Int(get(d, "max_subnets", base.max_subnets)),
        Bool(get(d, "subnet_ban_cidr", base.subnet_ban_cidr)),
        Int(get(d, "subnet_ban_cidr_min_bad_ips", base.subnet_ban_cidr_min_bad_ips)),
        rt,
        st_ips,
        st_ev,
    )
    (1 <= e.subspace_k <= 16) || throw(ArgumentError("subspace_k must be in 1..16"))
    (0.0f0 <= e.max_sup_suppression <= 1.0f0) || throw(ArgumentError("max_sup_suppression must be in [0, 1]"))
    (0.0f0 <= e.threshold_jitter <= 0.15f0) || throw(ArgumentError("threshold_jitter must be in [0, 0.15]"))
    e.ban_jitter_sec >= 0.0f0 || throw(ArgumentError("ban_jitter_sec must be >= 0"))
    e.max_subnets >= 64 || throw(ArgumentError("max_subnets must be >= 64"))
    return e
end

function load_config(path::AbstractString)::MLBanConfig
    raw = TOML.parsefile(path)
    def = default_config()

    defaults_raw = get(raw, "defaults", Dict{String,Any}())
    def_win_dict = get(defaults_raw, "windows", Dict{String,Any}())
    def_ml_dict  = get(defaults_raw, "ml", Dict{String,Any}())
    def_act_dict = get(defaults_raw, "actuator", Dict{String,Any}())
    def_ens_dict = get(defaults_raw, "ensemble", Dict{String,Any}())

    services_raw = get(raw, "services", nothing)
    (services_raw isa AbstractDict && !isempty(services_raw)) ||
        throw(ArgumentError("Configuration must define at least one [services.<http|ssh|smtp|ftp>] section"))

    services = Dict{Symbol,ServiceConfig}()
    for (svc_key, svc_dict) in services_raw
        svc_sym = Symbol(lowercase(strip(string(svc_key))))
        svc_sym in SUPPORTED_SERVICES || throw(ArgumentError("Unsupported service '$svc_key' (supported: http, ssh, smtp, ftp)"))
        svc_dict isa AbstractDict || throw(ArgumentError("[services.$svc_key] must be a table"))

        base_sc = default_service_config(svc_sym; enabled=true)
        # Layer 1: [defaults.*] overrides service builtin defaults
        win1 = _merge_windows(base_sc.windows, def_win_dict)
        ml1  = _merge_ml(base_sc.ml, def_ml_dict)
        act1 = _merge_actuator(base_sc.actuator, def_act_dict)
        ens1 = _merge_ensemble(base_sc.ensemble, def_ens_dict)

        # Layer 2: [services.<svc>.*] overrides [defaults.*]
        win2 = _merge_windows(win1, get(svc_dict, "windows", Dict{String,Any}()))
        ml2  = _merge_ml(ml1, get(svc_dict, "ml", Dict{String,Any}()))
        act2 = _merge_actuator(act1, get(svc_dict, "actuator", Dict{String,Any}()))
        ens2 = _merge_ensemble(ens1, get(svc_dict, "ensemble", Dict{String,Any}()))

        enabled = Bool(get(svc_dict, "enabled", true))
        paths = String[string(p) for p in get(svc_dict, "paths", base_sc.paths)]
        j_units = String[string(u) for u in get(svc_dict, "journal_units", base_sc.journal_units)]
        j_cmd = String[string(c) for c in get(svc_dict, "journal_cmd", base_sc.journal_cmd)]
        fmt = haskey(svc_dict, "format") ? _parse_format(string(svc_dict["format"])) : base_sc.format
        poll_ms = Int(get(svc_dict, "poll_interval_ms", base_sc.poll_interval_ms))
        start_end = Bool(get(svc_dict, "start_at_end", base_sc.start_at_end))

        if enabled && isempty(paths) && isempty(j_units) && isempty(j_cmd)
            throw(ArgumentError("Enabled service '$svc_sym' must specify at least one of 'paths', 'journal_units', or 'journal_cmd'"))
        end

        services[svc_sym] = ServiceConfig(svc_sym, enabled, paths, j_units, j_cmd, fmt, poll_ms, start_end, win2, ml2, act2, ens2)
    end

    any(sc -> sc.enabled, values(services)) ||
        throw(ArgumentError("At least one service in [services.*] must have enabled = true"))

    d_raw = get(raw, "daemon", Dict{String,Any}())
    daemon = DaemonConfig(
        string(get(d_raw, "socket_path", def.daemon.socket_path)),
        string(get(d_raw, "db_path", def.daemon.db_path)),
        string(get(d_raw, "model_dir", def.daemon.model_dir)),
        Float64(get(d_raw, "gc_interval_sec", def.daemon.gc_interval_sec)),
    )

    m_raw = get(raw, "metrics", nothing)
    metrics = if m_raw isa AbstractDict
        base_m = default_metrics_config(; enabled=true)
        port = Int(get(m_raw, "port", base_m.port))
        (0 <= port <= 65535) || throw(ArgumentError("metrics.port must be in 0..65535, got $port"))
        MetricsConfig(
            Bool(get(m_raw, "enabled", base_m.enabled)),
            strip(string(get(m_raw, "host", base_m.host))),
            port,
            strip(string(get(m_raw, "textfile_path", base_m.textfile_path))),
            Bool(get(m_raw, "collect_process", base_m.collect_process)),
            Bool(get(m_raw, "collect_gc", base_m.collect_gc)),
        )
    else
        default_metrics_config(; enabled=false)
    end

    g_raw = get(raw, "geoip", nothing)
    geoip = if g_raw isa AbstractDict
        GeoIPConfig(
            Bool(get(g_raw, "enabled", false)),
            strip(string(get(g_raw, "country_db_path", ""))),
            strip(string(get(g_raw, "asn_db_path", ""))),
        )
    else
        default_geoip_config()
    end

    i_raw = get(raw, "intel", nothing)
    intel = if i_raw isa AbstractDict
        base_i = default_intel_policy(; enabled=true)
        mode = haskey(i_raw, "mode") ? _parse_intel_mode(string(i_raw["mode"])) : base_i.mode
        feeds = IntelFeedSource[]
        for (idx, f_item) in enumerate(get(i_raw, "feeds", Any[]))
            f_item isa AbstractDict || continue
            fname = strip(string(get(f_item, "name", "feed_$(idx)")))
            furl = strip(string(get(f_item, "url", "")))
            fpath = strip(string(get(f_item, "path", "")))
            (!isempty(furl) || !isempty(fpath)) && push!(feeds, IntelFeedSource(fname, furl, fpath))
        end
        for (idx, p_str) in enumerate(get(i_raw, "paths", Any[]))
            p = strip(string(p_str))
            !isempty(p) && push!(feeds, IntelFeedSource("local_$(idx)", "", p))
        end
        hr = Set{String}(uppercase(strip(string(c))) for c in get(i_raw, "high_risk_countries", Any[]) if !isempty(strip(string(c))))
        bl = Set{String}(uppercase(strip(string(c))) for c in get(i_raw, "blocked_countries", Any[]) if !isempty(strip(string(c))))
        IntelPolicyConfig(
            Bool(get(i_raw, "enabled", false)),
            mode,
            strip(string(get(i_raw, "cache_dir", base_i.cache_dir))),
            max(1, Int(get(i_raw, "refresh_interval_minutes", base_i.refresh_interval_minutes))),
            max(1.0, Float64(get(i_raw, "timeout_sec", base_i.timeout_sec))),
            clamp(Float32(get(i_raw, "feed_score_boost", base_i.feed_score_boost)), 0.0f0, 1.0f0),
            Bool(get(i_raw, "ban_on_bad_event", base_i.ban_on_bad_event)),
            clamp(Float32(get(i_raw, "country_score_boost", base_i.country_score_boost)), 0.0f0, 1.0f0),
            hr,
            bl,
            feeds,
        )
    else
        default_intel_policy()
    end

    a_raw = get(raw, "alerts", nothing)
    alerts = if a_raw isa AbstractDict
        base_a = default_alerts_config(; enabled=false)
        ev_set = if haskey(a_raw, "events")
            Set{Symbol}(Symbol(lowercase(strip(string(e)))) for e in a_raw["events"])
        else
            base_a.events
        end
        tg_raw = get(a_raw, "telegram", Dict{String,Any}())
        tg = TelegramConfig(
            Bool(get(tg_raw, "enabled", false)),
            strip(string(get(tg_raw, "bot_token", ""))),
            strip(string(get(tg_raw, "chat_id", ""))),
            Int(get(tg_raw, "thread_id", 0)),
            max(1.0, Float64(get(tg_raw, "timeout_sec", 5.0))),
        )
        whs = WebhookConfig[]
        for (idx, w_item) in enumerate(get(a_raw, "webhooks", Any[]))
            w_item isa AbstractDict || continue
            hdrs = Dict{String,String}()
            if haskey(w_item, "headers") && w_item["headers"] isa AbstractDict
                for (k, v) in w_item["headers"]
                    hdrs[string(k)] = string(v)
                end
            end
            fmt = haskey(w_item, "format") ? _parse_webhook_format(string(w_item["format"])) : :json
            push!(whs, WebhookConfig(
                strip(string(get(w_item, "name", "webhook_$(idx)"))),
                Bool(get(w_item, "enabled", true)),
                strip(string(get(w_item, "url", ""))),
                fmt,
                hdrs,
                max(1.0, Float64(get(w_item, "timeout_sec", 5.0))),
            ))
        end
        AlertsConfig(
            Bool(get(a_raw, "enabled", false)),
            ev_set,
            max(0.0, Float64(get(a_raw, "dedup_window_sec", base_a.dedup_window_sec))),
            max(0, Int(get(a_raw, "max_alerts_per_minute", base_a.max_alerts_per_minute))),
            max(0, Int(get(a_raw, "max_retries", base_a.max_retries))),
            tg,
            whs,
        )
    else
        default_alerts_config()
    end

    return MLBanConfig(services, daemon, metrics, geoip, intel, alerts)
end

end # module Config
