module Config

using SHA
using TOML
using ..Types: CIDRRange, SUPPORTED_SERVICES, DEFAULT_TENANT
using ..ThreatIntel: IntelFeedSource, IntelPolicyConfig, default_intel_policy
using ..Alerts: TelegramConfig, WebhookConfig, AlertsConfig, default_alerts_config
using ..CrowdSec: CrowdSecConfig, default_crowdsec_config

export MLBanConfig, ServiceConfig, WindowsConfig, MLConfig, ActuatorConfig, EnsembleConfig,
       DaemonConfig, MetricsConfig, GeoIPConfig, IntelFeedSource, IntelPolicyConfig,
       TelegramConfig, WebhookConfig, AlertsConfig, CrowdSecConfig,
       ClusterConfig, WebUIConfig,
       TenantConfig, APIKeyConfig, EnterpriseConfig, PluginsConfig,
       hash_api_token,
       load_config, default_config, default_service_config, default_ensemble_config,
       default_metrics_config, default_geoip_config, default_intel_policy, default_alerts_config,
       default_crowdsec_config, default_cluster_config, default_webui_config,
       default_enterprise_config, default_plugins_config, enabled_services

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
    crowdsec::CrowdSecConfig
end

function ActuatorConfig(
    mode::Symbol,
    jail_name::String,
    max_bans_per_minute::Int,
    circuit_breaker_override_score::Float32,
    ban_cooldown_sec::Float64,
    unban_immunity_sec::Float64,
    whitelist::Vector{CIDRRange},
    fail2ban_bantime_sec::Float64,
)
    return ActuatorConfig(
        mode,
        jail_name,
        max_bans_per_minute,
        circuit_breaker_override_score,
        ban_cooldown_sec,
        unban_immunity_sec,
        whitelist,
        fail2ban_bantime_sec,
        default_crowdsec_config(),
    )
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
    # Sequential model (GRU / LSTM) ensemble member
    seq_enabled::Bool
    seq_arch::Symbol
    seq_len::Int
    seq_hidden_dim::Int
    seq_threshold::Float32
    seq_min_samples::Int
end

function EnsembleConfig(
    enabled::Bool,
    subspace_k::Int,
    max_sup_suppression::Float32,
    robust_threshold::Float32,
    subnet_threshold::Float32,
    vote_threshold::Float32,
    vote_k::Int,
    nat_guard_max_fails::Int,
    early_eval_bad_events::Int,
    threshold_jitter::Float32,
    ban_jitter_sec::Float32,
    max_subnets::Int,
    subnet_ban_cidr::Bool,
    subnet_ban_cidr_min_bad_ips::Int,
    robust_tau::NTuple{4,Float32},
    subnet_tau_ips::Float32,
    subnet_tau_events::Float32,
)
    return EnsembleConfig(
        enabled, subspace_k, max_sup_suppression, robust_threshold, subnet_threshold,
        vote_threshold, vote_k, nat_guard_max_fails, early_eval_bad_events,
        threshold_jitter, ban_jitter_sec, max_subnets, subnet_ban_cidr,
        subnet_ban_cidr_min_bad_ips, robust_tau, subnet_tau_ips, subnet_tau_events,
        true, :gru, 24, 16, 0.92f0, 24,
    )
end

function default_ensemble_config(service::Symbol)::EnsembleConfig
    if service === :ssh
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
            true, :gru, 24, 16, 0.92f0, 24,
        )
    elseif service === :smtp
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 8.0f0, 3.0f0), 8.0f0, 32.0f0,
            true, :gru, 24, 16, 0.92f0, 24,
        )
    elseif service === :ftp
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 6.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
            true, :gru, 24, 16, 0.92f0, 24,
        )
    elseif service === :vpn
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.015f0, 0.35f0, 65536, false, 12,
            (10.0f0, 5.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
            true, :gru, 24, 16, 0.92f0, 24,
        )
    else
        return EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 5,
            0.015f0, 0.35f0, 65536, false, 12,
            (25.0f0, 18.0f0, 15.0f0, 12.0f0), 8.0f0, 60.0f0,
            true, :gru, 24, 16, 0.92f0, 24,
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
    journal_kernel::Bool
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
    ensemble::EnsembleConfig,
)
    return ServiceConfig(
        name, enabled, paths, journal_units, journal_cmd, format,
        poll_interval_ms, start_at_end, windows, ml, actuator, ensemble, false,
    )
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
        default_ensemble_config(name), false,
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

struct ClusterConfig
    enabled::Bool
    role::Symbol                 # :standalone, :agent, :collector
    node_id::String
    collector_url::String
    bind_host::String
    bind_port::Int
    shared_secret::String
    sync_interval_sec::Float64
    timeout_sec::Float64
    global_ban_propagation::Bool
    global_ban_min_nodes::Int
    global_ban_min_score::Float32
    global_ban_ttl_sec::Float64
    global_ban_window_sec::Float64
    feedback_sync_enabled::Bool
    max_skew_sec::Float64
end

function default_cluster_config(; enabled::Bool=false, role::Symbol=:standalone)::ClusterConfig
    nid = try
        gethostname()
    catch
        "mlban-node"
    end
    return ClusterConfig(
        enabled,
        role,
        nid,
        "",
        "127.0.0.1",
        9181,
        "",
        5.0,
        5.0,
        true,
        1,
        0.94f0,
        3600.0,
        600.0,
        true,
        300.0,
    )
end

struct WebUIConfig
    enabled::Bool
    host::String
    port::Int
    read_token::String
    allow_actions::Bool
    admin_token::String
end

function default_webui_config(; enabled::Bool=false)::WebUIConfig
    return WebUIConfig(enabled, "127.0.0.1", 9180, "", false, "")
end

@inline function hash_api_token(raw::AbstractString)::String
    return bytes2hex(SHA.sha256(Vector{UInt8}(codeunits(raw))))
end

const VALID_RBAC_ROLES = (:viewer, :operator, :auditor, :admin)

struct TenantConfig
    id::String
    display_name::String
    enabled::Bool
    max_bans_per_minute::Int
    whitelist::Vector{CIDRRange}
    services::Dict{Symbol,ServiceConfig}
end

struct APIKeyConfig
    id::String
    name::String
    token_hash::String
    role::Symbol
    tenant_id::String
    enabled::Bool
end

function APIKeyConfig(
    id::AbstractString,
    name::AbstractString;
    token::AbstractString="",
    token_hash::AbstractString="",
    role::Symbol=:viewer,
    tenant_id::AbstractString="*",
    enabled::Bool=true,
)
    role in VALID_RBAC_ROLES || throw(ArgumentError("Invalid RBAC role: $role (expected one of $VALID_RBAC_ROLES)"))
    th = !isempty(token_hash) ? lowercase(strip(String(token_hash))) : hash_api_token(token)
    !isempty(th) || throw(ArgumentError("APIKeyConfig requires non-empty token or token_hash"))
    tid = strip(String(tenant_id))
    isempty(tid) && (tid = "*")
    return APIKeyConfig(String(id), String(name), th, role, tid, enabled)
end

struct EnterpriseConfig
    enabled::Bool
    audit_enabled::Bool
    audit_hmac_secret::String
    audit_retention_days::Int
    require_rbac::Bool
    api_rate_limit_per_min::Int
    api_keys::Vector{APIKeyConfig}
end

function default_enterprise_config(; enabled::Bool=false)::EnterpriseConfig
    return EnterpriseConfig(enabled, enabled, "", 365, enabled, 120, APIKeyConfig[])
end

struct PluginsConfig
    enabled::Bool
    plugins_dir::String
    allow_julia_plugins::Bool
    allowed_sha256::Dict{String,String}
    http_timeout_sec::Float64
end

function default_plugins_config(; enabled::Bool=false)::PluginsConfig
    return PluginsConfig(enabled, "plugins", false, Dict{String,String}(), 2.0)
end

struct MLBanConfig
    services::Dict{Symbol,ServiceConfig}
    daemon::DaemonConfig
    metrics::MetricsConfig
    geoip::GeoIPConfig
    intel::IntelPolicyConfig
    alerts::AlertsConfig
    cluster::ClusterConfig
    webui::WebUIConfig
    tenants::Dict{String,TenantConfig}
    enterprise::EnterpriseConfig
    plugins::PluginsConfig
end

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig) =
    MLBanConfig(services, daemon, default_metrics_config(; enabled=false), default_geoip_config(), default_intel_policy(), default_alerts_config(), default_cluster_config(), default_webui_config(), Dict{String,TenantConfig}(), default_enterprise_config(), default_plugins_config())

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig, metrics::MetricsConfig) =
    MLBanConfig(services, daemon, metrics, default_geoip_config(), default_intel_policy(), default_alerts_config(), default_cluster_config(), default_webui_config(), Dict{String,TenantConfig}(), default_enterprise_config(), default_plugins_config())

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig, metrics::MetricsConfig, geoip::GeoIPConfig, intel::IntelPolicyConfig, alerts::AlertsConfig) =
    MLBanConfig(services, daemon, metrics, geoip, intel, alerts, default_cluster_config(), default_webui_config(), Dict{String,TenantConfig}(), default_enterprise_config(), default_plugins_config())

MLBanConfig(services::Dict{Symbol,ServiceConfig}, daemon::DaemonConfig, metrics::MetricsConfig, geoip::GeoIPConfig, intel::IntelPolicyConfig, alerts::AlertsConfig, cluster::ClusterConfig, webui::WebUIConfig) =
    MLBanConfig(services, daemon, metrics, geoip, intel, alerts, cluster, webui, Dict{String,TenantConfig}(), default_enterprise_config(), default_plugins_config())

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
    elseif service === :vpn
        return ServiceConfig(
            :vpn,
            enabled,
            ["/var/log/openvpn/openvpn.log"],
            String[],
            String[],
            :syslog_vpn,
            100,
            true,
            WindowsConfig(30.0, 300.0, 900.0, 1800.0, 1.0, 256),
            MLConfig(0.90f0, 5, 40, 128, 256, 0.01f0, 100, 60, 2.5f0, 5.0f0, 0.04f0),
            ActuatorConfig(:dry_run, "mlban-vpn", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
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
        :vpn  => default_service_config(:vpn; enabled=false),
    )
    daemon = DaemonConfig("/tmp/mlban.sock", "data/mlban.sqlite", "data/models", 30.0)
    return MLBanConfig(services, daemon)
end

function _parse_mode(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low in ("dry-run", "dry_run") && return :dry_run
    low == "fail2ban" && return :fail2ban
    low == "crowdsec" && return :crowdsec
    low in ("both", "fail2ban+crowdsec", "crowdsec+fail2ban") && return :both
    throw(ArgumentError("Unsupported actuator mode: $s (expected 'dry-run', 'fail2ban', 'crowdsec', or 'both')"))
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
    low == "syslog_vpn" && return :syslog_vpn
    low == "openvpn" && return :openvpn
    low == "wireguard" && return :wireguard
    throw(ArgumentError("Unsupported log format: $s"))
end

function _parse_cluster_role(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low == "standalone" && return :standalone
    low == "agent" && return :agent
    low == "collector" && return :collector
    throw(ArgumentError("Unsupported cluster role: $s (expected 'standalone', 'agent', or 'collector')"))
end

function _parse_seq_arch(s::AbstractString)::Symbol
    low = lowercase(strip(s))
    low == "gru" && return :gru
    low == "lstm" && return :lstm
    throw(ArgumentError("Unsupported sequence arch: $s (expected 'gru' or 'lstm')"))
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

function _merge_crowdsec(base::CrowdSecConfig, d::AbstractDict)::CrowdSecConfig
    isempty(d) && return base
    dtype = lowercase(strip(string(get(d, "decision_type", base.decision_type))))
    dtype in ("ban", "captcha") || throw(ArgumentError("Unsupported crowdsec decision_type: $dtype (expected 'ban' or 'captcha')"))
    esc = Float32(get(d, "captcha_escalate_score", base.captcha_escalate_score))
    (esc == 0.0f0 || (0.0f0 < esc <= 1.0f0)) ||
        throw(ArgumentError("captcha_escalate_score must be 0.0 (disabled) or in (0, 1], got $esc"))
    bt = Float64(get(d, "bantime_sec", get(d, "duration_sec", base.bantime_sec)))
    bt >= 0.0 || throw(ArgumentError("crowdsec.bantime_sec must be >= 0, got $bt"))
    t_sec = Float64(get(d, "timeout_sec", base.timeout_sec))
    t_sec > 0.0 || throw(ArgumentError("crowdsec.timeout_sec must be > 0, got $t_sec"))
    scen_pref = strip(string(get(d, "scenario_prefix", base.scenario_prefix)))
    !isempty(scen_pref) || throw(ArgumentError("crowdsec.scenario_prefix must not be empty"))
    orig = strip(string(get(d, "origin", base.origin)))
    !isempty(orig) || throw(ArgumentError("crowdsec.origin must not be empty"))

    return CrowdSecConfig(
        strip(string(get(d, "lapi_url", base.lapi_url))),
        strip(string(get(d, "machine_id", base.machine_id))),
        string(get(d, "password", base.password)),
        strip(string(get(d, "credentials_path", base.credentials_path))),
        dtype,
        esc,
        bt,
        scen_pref,
        orig,
        t_sec,
        Bool(get(d, "sync_external_unbans", base.sync_external_unbans)),
    )
end

function _merge_actuator(
    base::ActuatorConfig,
    d::AbstractDict;
    crowdsec_dict::AbstractDict=Dict{String,Any}(),
)::ActuatorConfig
    wl = if haskey(d, "whitelist")
        CIDRRange[CIDRRange(string(c)) for c in d["whitelist"]]
    else
        base.whitelist
    end
    mode = haskey(d, "mode") ? _parse_mode(string(d["mode"])) : base.mode
    max_bpm = Int(get(d, "max_bans_per_minute", base.max_bans_per_minute))
    max_bpm >= 1 || throw(ArgumentError("max_bans_per_minute must be >= 1, got $max_bpm"))
    bantime_sec = Float64(get(d, "bantime_sec", get(d, "fail2ban_bantime_sec", base.fail2ban_bantime_sec)))
    bantime_sec > 0.0 || throw(ArgumentError("fail2ban_bantime_sec must be > 0, got $bantime_sec"))

    cs_inline = get(d, "crowdsec", nothing)
    cs_mid = cs_inline isa AbstractDict ? _merge_crowdsec(base.crowdsec, cs_inline) : base.crowdsec
    cs_final = _merge_crowdsec(cs_mid, crowdsec_dict)

    return ActuatorConfig(
        mode,
        string(get(d, "jail_name", base.jail_name)),
        max_bpm,
        Float32(get(d, "circuit_breaker_override_score", base.circuit_breaker_override_score)),
        Float64(get(d, "ban_cooldown_sec", base.ban_cooldown_sec)),
        Float64(get(d, "unban_immunity_sec", base.unban_immunity_sec)),
        wl,
        bantime_sec,
        cs_final,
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

    seq_arch = haskey(d, "seq_arch") ? _parse_seq_arch(string(d["seq_arch"])) : base.seq_arch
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
        Bool(get(d, "seq_enabled", base.seq_enabled)),
        seq_arch,
        Int(get(d, "seq_len", base.seq_len)),
        Int(get(d, "seq_hidden_dim", base.seq_hidden_dim)),
        Float32(get(d, "seq_threshold", base.seq_threshold)),
        Int(get(d, "seq_min_samples", base.seq_min_samples)),
    )
    (1 <= e.subspace_k <= 16) || throw(ArgumentError("subspace_k must be in 1..16"))
    (0.0f0 <= e.max_sup_suppression <= 1.0f0) || throw(ArgumentError("max_sup_suppression must be in [0, 1]"))
    (0.0f0 <= e.threshold_jitter <= 0.15f0) || throw(ArgumentError("threshold_jitter must be in [0, 0.15]"))
    e.ban_jitter_sec >= 0.0f0 || throw(ArgumentError("ban_jitter_sec must be >= 0"))
    e.max_subnets >= 64 || throw(ArgumentError("max_subnets must be >= 64"))
    (4 <= e.seq_len <= 64) || throw(ArgumentError("seq_len must be in 4..64"))
    (4 <= e.seq_hidden_dim <= 128) || throw(ArgumentError("seq_hidden_dim must be in 4..128"))
    (0.50f0 <= e.seq_threshold <= 0.999f0) || throw(ArgumentError("seq_threshold must be in [0.50, 0.999]"))
    e.seq_min_samples >= 4 || throw(ArgumentError("seq_min_samples must be >= 4"))
    return e
end

function load_config(path::AbstractString)::MLBanConfig
    raw = TOML.parsefile(path)
    def = default_config()

    root_cs_raw = get(raw, "crowdsec", Dict{String,Any}())
    root_cs_dict = root_cs_raw isa AbstractDict ? root_cs_raw : Dict{String,Any}()
    defaults_raw = get(raw, "defaults", Dict{String,Any}())
    def_win_dict = get(defaults_raw, "windows", Dict{String,Any}())
    def_ml_dict  = get(defaults_raw, "ml", Dict{String,Any}())
    def_act_dict = get(defaults_raw, "actuator", Dict{String,Any}())
    def_cs_raw   = get(defaults_raw, "crowdsec", Dict{String,Any}())
    def_cs_dict  = def_cs_raw isa AbstractDict ? def_cs_raw : Dict{String,Any}()
    def_ens_dict = get(defaults_raw, "ensemble", Dict{String,Any}())

    c_raw = get(raw, "cluster", nothing)
    cluster = if c_raw isa AbstractDict
        base_c = default_cluster_config(; enabled=true)
        role = haskey(c_raw, "role") ? _parse_cluster_role(string(c_raw["role"])) : base_c.role
        c_en = Bool(get(c_raw, "enabled", role !== :standalone))
        bport = Int(get(c_raw, "bind_port", base_c.bind_port))
        (0 <= bport <= 65535) || throw(ArgumentError("cluster.bind_port must be in 0..65535, got $bport"))
        sec = strip(string(get(c_raw, "shared_secret", "")))
        isempty(sec) && (sec = strip(get(ENV, "MLBAN_CLUSTER_SECRET", "")))
        nid = strip(string(get(c_raw, "node_id", base_c.node_id)))
        isempty(nid) && (nid = base_c.node_id)
        ClusterConfig(
            c_en,
            role,
            nid,
            strip(string(get(c_raw, "collector_url", base_c.collector_url))),
            strip(string(get(c_raw, "bind_host", base_c.bind_host))),
            bport,
            sec,
            max(0.5, Float64(get(c_raw, "sync_interval_sec", base_c.sync_interval_sec))),
            max(1.0, Float64(get(c_raw, "timeout_sec", base_c.timeout_sec))),
            Bool(get(c_raw, "global_ban_propagation", base_c.global_ban_propagation)),
            max(1, Int(get(c_raw, "global_ban_min_nodes", base_c.global_ban_min_nodes))),
            clamp(Float32(get(c_raw, "global_ban_min_score", base_c.global_ban_min_score)), 0.0f0, 1.0f0),
            max(10.0, Float64(get(c_raw, "global_ban_ttl_sec", base_c.global_ban_ttl_sec))),
            max(10.0, Float64(get(c_raw, "global_ban_window_sec", base_c.global_ban_window_sec))),
            Bool(get(c_raw, "feedback_sync_enabled", base_c.feedback_sync_enabled)),
            max(5.0, Float64(get(c_raw, "max_skew_sec", base_c.max_skew_sec))),
        )
    else
        default_cluster_config()
    end

    w_raw = get(raw, "webui", nothing)
    webui = if w_raw isa AbstractDict
        base_w = default_webui_config(; enabled=true)
        wport = Int(get(w_raw, "port", base_w.port))
        (0 <= wport <= 65535) || throw(ArgumentError("webui.port must be in 0..65535, got $wport"))
        allow_act = Bool(get(w_raw, "allow_actions", false))
        adm_tok = strip(string(get(w_raw, "admin_token", "")))
        isempty(adm_tok) && (adm_tok = strip(get(ENV, "MLBAN_WEBUI_ADMIN_TOKEN", "")))
        read_tok = strip(string(get(w_raw, "read_token", "")))
        isempty(read_tok) && (read_tok = strip(get(ENV, "MLBAN_WEBUI_READ_TOKEN", "")))
        if allow_act && isempty(adm_tok)
            throw(ArgumentError("webui.allow_actions = true requires a non-empty webui.admin_token (or MLBAN_WEBUI_ADMIN_TOKEN)"))
        end
        WebUIConfig(
            Bool(get(w_raw, "enabled", base_w.enabled)),
            strip(string(get(w_raw, "host", base_w.host))),
            wport,
            read_tok,
            allow_act,
            adm_tok,
        )
    else
        default_webui_config()
    end

    is_pure_collector = cluster.enabled && cluster.role === :collector

    services_raw = get(raw, "services", nothing)
    if !(services_raw isa AbstractDict && !isempty(services_raw))
        is_pure_collector || throw(ArgumentError("Configuration must define at least one [services.<http|ssh|smtp|ftp|vpn>] section"))
        services_raw = Dict{String,Any}()
    end

    services = Dict{Symbol,ServiceConfig}()
    for (svc_key, svc_dict) in services_raw
        svc_sym = Symbol(lowercase(strip(string(svc_key))))
        svc_sym in SUPPORTED_SERVICES || throw(ArgumentError("Unsupported service '$svc_key' (supported: http, ssh, smtp, ftp, vpn)"))
        svc_dict isa AbstractDict || throw(ArgumentError("[services.$svc_key] must be a table"))

        base_sc = default_service_config(svc_sym; enabled=true)
        # Layer 0 & 1: [crowdsec] -> [defaults.crowdsec] -> [defaults.actuator]
        cs0  = _merge_crowdsec(base_sc.actuator.crowdsec, root_cs_dict)
        cs1  = _merge_crowdsec(cs0, def_cs_dict)
        act0 = ActuatorConfig(
            base_sc.actuator.mode,
            base_sc.actuator.jail_name,
            base_sc.actuator.max_bans_per_minute,
            base_sc.actuator.circuit_breaker_override_score,
            base_sc.actuator.ban_cooldown_sec,
            base_sc.actuator.unban_immunity_sec,
            base_sc.actuator.whitelist,
            base_sc.actuator.fail2ban_bantime_sec,
            cs1,
        )
        win1 = _merge_windows(base_sc.windows, def_win_dict)
        ml1  = _merge_ml(base_sc.ml, def_ml_dict)
        act1 = _merge_actuator(act0, def_act_dict)
        ens1 = _merge_ensemble(base_sc.ensemble, def_ens_dict)

        # Layer 2: [services.<svc>.*] overrides [defaults.*]
        svc_cs_raw  = get(svc_dict, "crowdsec", Dict{String,Any}())
        svc_cs_dict = svc_cs_raw isa AbstractDict ? svc_cs_raw : Dict{String,Any}()
        win2 = _merge_windows(win1, get(svc_dict, "windows", Dict{String,Any}()))
        ml2  = _merge_ml(ml1, get(svc_dict, "ml", Dict{String,Any}()))
        act2 = _merge_actuator(act1, get(svc_dict, "actuator", Dict{String,Any}()); crowdsec_dict=svc_cs_dict)
        ens2 = _merge_ensemble(ens1, get(svc_dict, "ensemble", Dict{String,Any}()))

        enabled = Bool(get(svc_dict, "enabled", true))
        paths = String[string(p) for p in get(svc_dict, "paths", base_sc.paths)]
        j_units = String[string(u) for u in get(svc_dict, "journal_units", base_sc.journal_units)]
        j_cmd = String[string(c) for c in get(svc_dict, "journal_cmd", base_sc.journal_cmd)]
        j_kernel = Bool(get(svc_dict, "journal_kernel", false))
        fmt = haskey(svc_dict, "format") ? _parse_format(string(svc_dict["format"])) : base_sc.format
        poll_ms = Int(get(svc_dict, "poll_interval_ms", base_sc.poll_interval_ms))
        start_end = Bool(get(svc_dict, "start_at_end", base_sc.start_at_end))

        if enabled && isempty(paths) && isempty(j_units) && isempty(j_cmd) && !j_kernel
            throw(ArgumentError("Enabled service '$svc_sym' must specify at least one of 'paths', 'journal_units', 'journal_cmd', or 'journal_kernel = true'"))
        end

        services[svc_sym] = ServiceConfig(svc_sym, enabled, paths, j_units, j_cmd, fmt, poll_ms, start_end, win2, ml2, act2, ens2, j_kernel)
    end

    if !is_pure_collector
        any(sc -> sc.enabled, values(services)) ||
            throw(ArgumentError("At least one service in [services.*] must have enabled = true"))
    end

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

    # Parse [enterprise] & [[enterprise.api_keys]]
    e_raw = get(raw, "enterprise", nothing)
    enterprise = if e_raw isa AbstractDict
        ent_en = Bool(get(e_raw, "enabled", false))
        aud_en = Bool(get(e_raw, "audit_enabled", ent_en))
        aud_sec = strip(string(get(e_raw, "audit_hmac_secret", "")))
        isempty(aud_sec) && (aud_sec = strip(get(ENV, "MLBAN_AUDIT_SECRET", "")))
        aud_ret = max(1, Int(get(e_raw, "audit_retention_days", 365)))
        req_rbac = Bool(get(e_raw, "require_rbac", ent_en))
        rate_lim = max(0, Int(get(e_raw, "api_rate_limit_per_min", 120)))
        akeys = APIKeyConfig[]
        for (idx, k_item) in enumerate(get(e_raw, "api_keys", Any[]))
            k_item isa AbstractDict || continue
            kid = strip(string(get(k_item, "id", "key_$(idx)")))
            kname = strip(string(get(k_item, "name", kid)))
            raw_tok = string(get(k_item, "token", ""))
            tok_env = strip(string(get(k_item, "token_env", "")))
            if isempty(raw_tok) && !isempty(tok_env)
                raw_tok = get(ENV, tok_env, "")
            end
            tok_hash = strip(string(get(k_item, "token_hash", "")))
            (isempty(raw_tok) && isempty(tok_hash)) && continue
            role_s = lowercase(strip(string(get(k_item, "role", "viewer"))))
            role_sym = Symbol(role_s)
            role_sym in VALID_RBAC_ROLES || throw(ArgumentError("Invalid enterprise.api_keys role '$role_s' (expected viewer|operator|auditor|admin)"))
            ktid = strip(string(get(k_item, "tenant_id", "*")))
            ken = Bool(get(k_item, "enabled", true))
            push!(akeys, APIKeyConfig(kid, kname; token=raw_tok, token_hash=tok_hash, role=role_sym, tenant_id=ktid, enabled=ken))
        end
        EnterpriseConfig(ent_en, aud_en, aud_sec, aud_ret, req_rbac, rate_lim, akeys)
    else
        default_enterprise_config()
    end

    # Parse [plugins]
    p_raw = get(raw, "plugins", nothing)
    plugins = if p_raw isa AbstractDict
        allow_map = Dict{String,String}()
        raw_allow = get(p_raw, "allowed_sha256", Dict{String,Any}())
        if raw_allow isa AbstractDict
            for (k, v) in raw_allow
                allow_map[strip(string(k))] = lowercase(strip(string(v)))
            end
        end
        PluginsConfig(
            Bool(get(p_raw, "enabled", false)),
            strip(string(get(p_raw, "plugins_dir", "plugins"))),
            Bool(get(p_raw, "allow_julia_plugins", false)),
            allow_map,
            max(0.2, Float64(get(p_raw, "http_timeout_sec", 2.0))),
        )
    else
        default_plugins_config()
    end

    # Parse optional [tenants.<id>] multi-tenant configurations
    tenants = Dict{String,TenantConfig}()
    t_raw = get(raw, "tenants", nothing)
    if t_raw isa AbstractDict
        for (tkey, tdict) in t_raw
            tid = lowercase(strip(string(tkey)))
            occursin(r"^[a-z0-9][a-z0-9_-]{0,63}$", tid) ||
                throw(ArgumentError("Invalid tenant id '$tid' (must match ^[a-z0-9][a-z0-9_-]{0,63}\$)"))
            tdict isa AbstractDict || throw(ArgumentError("[tenants.$tkey] must be a table"))
            t_en = Bool(get(tdict, "enabled", true))
            t_name = strip(string(get(tdict, "display_name", tid)))
            t_bpm = max(1, Int(get(tdict, "max_bans_per_minute", 30)))
            t_wl = if haskey(tdict, "whitelist")
                CIDRRange[CIDRRange(string(c)) for c in tdict["whitelist"]]
            else
                CIDRRange[CIDRRange("127.0.0.1/8"), CIDRRange("::1/128")]
            end
            t_svcs = Dict{Symbol,ServiceConfig}()
            ts_raw = get(tdict, "services", Dict{String,Any}())
            if ts_raw isa AbstractDict
                for (svc_key, svc_dict) in ts_raw
                    svc_sym = Symbol(lowercase(strip(string(svc_key))))
                    svc_sym in SUPPORTED_SERVICES || throw(ArgumentError("Unsupported service '$svc_key' in tenant '$tid'"))
                    svc_dict isa AbstractDict || throw(ArgumentError("[tenants.$tid.services.$svc_key] must be a table"))
                    base_sc = default_service_config(svc_sym; enabled=true)
                    cs0 = _merge_crowdsec(base_sc.actuator.crowdsec, root_cs_dict)
                    cs1 = _merge_crowdsec(cs0, def_cs_dict)
                    act0 = ActuatorConfig(
                        base_sc.actuator.mode,
                        "mlban-$(tid)-$(svc_sym)",
                        t_bpm,
                        base_sc.actuator.circuit_breaker_override_score,
                        base_sc.actuator.ban_cooldown_sec,
                        base_sc.actuator.unban_immunity_sec,
                        copy(t_wl),
                        base_sc.actuator.fail2ban_bantime_sec,
                        cs1,
                    )
                    win1 = _merge_windows(base_sc.windows, def_win_dict)
                    ml1  = _merge_ml(base_sc.ml, def_ml_dict)
                    act1 = _merge_actuator(act0, def_act_dict)
                    ens1 = _merge_ensemble(base_sc.ensemble, def_ens_dict)

                    svc_cs_raw = get(svc_dict, "crowdsec", Dict{String,Any}())
                    svc_cs_dict = svc_cs_raw isa AbstractDict ? svc_cs_raw : Dict{String,Any}()
                    win2 = _merge_windows(win1, get(svc_dict, "windows", Dict{String,Any}()))
                    ml2  = _merge_ml(ml1, get(svc_dict, "ml", Dict{String,Any}()))
                    act2 = _merge_actuator(act1, get(svc_dict, "actuator", Dict{String,Any}()); crowdsec_dict=svc_cs_dict)
                    ens2 = _merge_ensemble(ens1, get(svc_dict, "ensemble", Dict{String,Any}()))

                    enabled = Bool(get(svc_dict, "enabled", true))
                    paths = String[string(p) for p in get(svc_dict, "paths", String[])]
                    j_units = String[string(u) for u in get(svc_dict, "journal_units", String[])]
                    j_cmd = String[string(c) for c in get(svc_dict, "journal_cmd", String[])]
                    j_kernel = Bool(get(svc_dict, "journal_kernel", false))
                    fmt = haskey(svc_dict, "format") ? _parse_format(string(svc_dict["format"])) : base_sc.format
                    poll_ms = Int(get(svc_dict, "poll_interval_ms", base_sc.poll_interval_ms))
                    start_end = Bool(get(svc_dict, "start_at_end", base_sc.start_at_end))
                    t_svcs[svc_sym] = ServiceConfig(svc_sym, enabled, paths, j_units, j_cmd, fmt, poll_ms, start_end, win2, ml2, act2, ens2, j_kernel)
                end
            end
            tenants[tid] = TenantConfig(tid, t_name, t_en, t_bpm, t_wl, t_svcs)
        end
    end

    return MLBanConfig(services, daemon, metrics, geoip, intel, alerts, cluster, webui, tenants, enterprise, plugins)
end

end # module Config
