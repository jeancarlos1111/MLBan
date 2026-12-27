module Types

using Sockets

export SUPPORTED_SERVICES, NUM_FEATURES, NUM_ROBUST, SEQ_DIM, DEFAULT_TENANT,
       HTTP_FEATURE_NAMES, SSH_FEATURE_NAMES, SMTP_FEATURE_NAMES, FTP_FEATURE_NAMES, VPN_FEATURE_NAMES,
       FEATURE_NAMES, SERVICE_FEATURE_NAMES, feature_names_for,
       LogEntry, SSHEvent, SMTPEvent, FTPEvent, VPNEvent, ServiceEvent,
       FeatureVector, RobustSignals, SubnetSignals, ZERO_ROBUST, ZERO_SUBNET,
       IPIntelContext, EMPTY_INTEL,
       Decision, ModelMetrics, CIDRRange, ip_in_cidr, cidr_overlaps

const SUPPORTED_SERVICES = (:http, :ssh, :smtp, :ftp, :vpn)
const NUM_FEATURES = 16
const NUM_ROBUST = 8
const SEQ_DIM = 8
const DEFAULT_TENANT = "default"

const HTTP_FEATURE_NAMES = (
    :req_rate_10s,
    :req_rate_60s,
    :burst_ratio,
    :ip_vs_global_rate_ratio,
    :err_4xx_ratio,
    :err_5xx_ratio,
    :unique_path_ratio,
    :path_entropy,
    :avg_query_length,
    :post_head_ratio,
    :ua_diversity,
    :empty_ua_ratio,
    :iat_mean_ms,
    :iat_cv,
    :slow_req_ratio,
    :bytes_per_req_log,
)

const SSH_FEATURE_NAMES = (
    :event_rate_short,
    :event_rate_med,
    :burst_ratio,
    :ip_vs_global_rate_ratio,
    :auth_fail_ratio,
    :invalid_user_ratio,
    :unique_user_ratio,
    :user_entropy,
    :root_target_ratio,
    :preauth_disconnect_ratio,
    :max_tries_exceeded_ratio,
    :zero_success_flag,
    :iat_mean_ms,
    :iat_cv,
    :banner_timeout_ratio,
    :port_churn_log,
)

const SMTP_FEATURE_NAMES = (
    :event_rate_short,
    :event_rate_med,
    :burst_ratio,
    :ip_vs_global_rate_ratio,
    :sasl_auth_fail_ratio,
    :rcpt_reject_5xx_ratio,
    :unique_account_ratio,
    :account_entropy,
    :tempfail_4xx_ratio,
    :lost_conn_preauth_ratio,
    :protocol_abuse_ratio,
    :zero_success_flag,
    :iat_mean_ms,
    :iat_cv,
    :slow_timeout_ratio,
    :multi_proto_flag,
)

const FTP_FEATURE_NAMES = (
    :event_rate_short,
    :event_rate_med,
    :burst_ratio,
    :ip_vs_global_rate_ratio,
    :auth_fail_ratio,
    :invalid_user_ratio,
    :unique_user_ratio,
    :user_entropy,
    :priv_anon_target_ratio,
    :preauth_disconnect_ratio,
    :protocol_abuse_ratio,
    :zero_success_flag,
    :iat_mean_ms,
    :iat_cv,
    :timeout_ratio,
    :port_churn_log,
)

const VPN_FEATURE_NAMES = (
    :event_rate_short,
    :event_rate_med,
    :burst_ratio,
    :ip_vs_global_rate_ratio,
    :handshake_fail_ratio,
    :auth_fail_ratio,
    :unique_peer_ratio,
    :peer_entropy,
    :tls_crypt_mac_fail_ratio,
    :preauth_drop_ratio,
    :proto_anomaly_ratio,
    :zero_tunnel_flag,
    :iat_mean_ms,
    :iat_cv,
    :handshake_timeout_ratio,
    :port_proto_churn_log,
)

const FEATURE_NAMES = HTTP_FEATURE_NAMES

const SERVICE_FEATURE_NAMES = Dict{Symbol,NTuple{NUM_FEATURES,Symbol}}(
    :http => HTTP_FEATURE_NAMES,
    :ssh  => SSH_FEATURE_NAMES,
    :smtp => SMTP_FEATURE_NAMES,
    :ftp  => FTP_FEATURE_NAMES,
    :vpn  => VPN_FEATURE_NAMES,
)

@inline function feature_names_for(service::Symbol)::NTuple{NUM_FEATURES,Symbol}
    service === :ssh && return SSH_FEATURE_NAMES
    service === :smtp && return SMTP_FEATURE_NAMES
    service === :ftp && return FTP_FEATURE_NAMES
    service === :vpn && return VPN_FEATURE_NAMES
    return HTTP_FEATURE_NAMES
end

"""
Parsed HTTP access log record.
"""
struct LogEntry
    ip::String
    timestamp::Float64
    method::Symbol
    path::String
    query_length::Int32
    status::Int16
    bytes_sent::Int64
    request_time_ms::Float32
    user_agent_hash::UInt64
    has_user_agent::Bool
end

"""
Parsed OpenSSH (`sshd`) security event from syslog or journald.
`kind` ∈ (:auth_fail, :invalid_user, :accepted, :preauth_disconnect, :banner_timeout, :max_tries)
"""
struct SSHEvent
    ip::String
    timestamp::Float64
    kind::Symbol
    user_hash::UInt64
    has_user::Bool
    is_root::Bool
    src_port::Int32
end

"""
Parsed Postfix / Dovecot mail security event from syslog or journald.
`daemon` ∈ (:postfix, :dovecot)
`kind` ∈ (:sasl_fail, :auth_ok, :rcpt_reject_5xx, :tempfail_4xx, :lost_conn_preauth, :proto_error, :timeout)
"""
struct SMTPEvent
    ip::String
    timestamp::Float64
    daemon::Symbol
    kind::Symbol
    account_hash::UInt64
    has_account::Bool
end

"""
Parsed FTP security event (`vsftpd`, `ProFTPD`, `Pure-FTPd`) from native log, syslog, or journald.
`daemon` ∈ (:vsftpd, :proftpd, :pureftpd)
`kind` ∈ (:login_ok, :auth_fail, :invalid_user, :preauth_disconnect, :proto_abuse, :timeout)
"""
struct FTPEvent
    ip::String
    timestamp::Float64
    daemon::Symbol
    kind::Symbol
    user_hash::UInt64
    has_user::Bool
    is_priv_or_anon::Bool
    src_port::Int32
end

"""
Parsed VPN security event (`OpenVPN` or `WireGuard`) from native log, syslog, or kernel journal.
`engine` ∈ (:openvpn, :wireguard)
`kind` ∈ (:session_ok, :auth_fail, :handshake_fail, :mac_tls_fail, :preauth_drop, :proto_anomaly, :handshake_timeout)
"""
struct VPNEvent
    ip::String
    timestamp::Float64
    engine::Symbol
    kind::Symbol
    peer_hash::UInt64
    has_peer::Bool
    src_port::Int32
    is_tcp::Bool
end

const ServiceEvent = Union{LogEntry,SSHEvent,SMTPEvent,FTPEvent,VPNEvent}

"""
Fixed-size 16-feature vector for ML inference across any service pipeline.
"""
const FeatureVector = NTuple{NUM_FEATURES,Float32}

"""
Side-channel 8-element monotone/long-window signal tuple (isbits, zero-alloc)
for adversarial evasion resistance without altering the 16-d ML FeatureVector.
"""
const RobustSignals = NTuple{NUM_ROBUST,Float32}
const ZERO_ROBUST = ntuple(_ -> 0.0f0, NUM_ROBUST)

"""
Collective subnet-level signals (/24 IPv4, /48 IPv6) over the long window.
"""
struct SubnetSignals
    distinct_ips::Float32
    bad_events::Float32
    distinct_targets::Float32
    bad_ips::Float32
end
const ZERO_SUBNET = SubnetSignals(0.0f0, 0.0f0, 0.0f0, 0.0f0)

"""
GeoIP + Threat Intel enrichment and policy context for an IP address.
"""
struct IPIntelContext
    country::String
    asn::UInt32
    as_org::String
    feeds::Vector{String}
    score_boost::Float32
    force_ban::Bool
    policy_member::Symbol    # :none, :intel, :geoip
    policy_reason::String
end
const EMPTY_INTEL = IPIntelContext("", UInt32(0), "", String[], 0.0f0, false, :none, "")

"""
Evaluation result produced by HybridEngine / BanActuator for a specific service.
"""
struct Decision
    service::Symbol
    ip::String
    timestamp::Float64
    score_if::Float32
    score_sup::Float32       # NaN32 when supervised model is not active
    score_final::Float32
    threshold_used::Float32
    action::Symbol           # :allow, :ban, :dry_ban, :circuit_break, :whitelisted, :immune, :cooldown
    reason::String
    features::FeatureVector
    robust::RobustSignals
    member::Symbol           # :hybrid, :sequence, :robust, :subnet, :vote, :intel, :geoip, :cluster, :manual, :warmup, :allow
    country::String
    asn::UInt32
    intel_feeds::String
    score_seq::Float32       # NaN32 when sequence model is not active
    node_id::String
    tenant_id::String
end

function Decision(
    service::Symbol,
    ip::String,
    timestamp::Float64,
    score_if::Float32,
    score_sup::Float32,
    score_final::Float32,
    threshold_used::Float32,
    action::Symbol,
    reason::String,
    features::FeatureVector,
    robust::RobustSignals,
    member::Symbol,
    country::String,
    asn::UInt32,
    intel_feeds::String,
    score_seq::Float32,
    node_id::String,
)
    return Decision(service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features, robust, member, country, asn, intel_feeds, score_seq, node_id, DEFAULT_TENANT)
end

function Decision(
    service::Symbol,
    ip::String,
    timestamp::Float64,
    score_if::Float32,
    score_sup::Float32,
    score_final::Float32,
    threshold_used::Float32,
    action::Symbol,
    reason::String,
    features::FeatureVector,
    robust::RobustSignals,
    member::Symbol,
    country::String,
    asn::UInt32,
    intel_feeds::String,
)
    return Decision(service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features, robust, member, country, asn, intel_feeds, NaN32, "", DEFAULT_TENANT)
end

function Decision(
    service::Symbol,
    ip::String,
    timestamp::Float64,
    score_if::Float32,
    score_sup::Float32,
    score_final::Float32,
    threshold_used::Float32,
    action::Symbol,
    reason::String,
    features::FeatureVector,
    robust::RobustSignals,
    member::Symbol,
)
    return Decision(service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features, robust, member, "", UInt32(0), "", NaN32, "", DEFAULT_TENANT)
end

function Decision(
    service::Symbol,
    ip::String,
    timestamp::Float64,
    score_if::Float32,
    score_sup::Float32,
    score_final::Float32,
    threshold_used::Float32,
    action::Symbol,
    reason::String,
    features::FeatureVector,
)
    return Decision(service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features, ZERO_ROBUST, :hybrid, "", UInt32(0), "", NaN32, "", DEFAULT_TENANT)
end

"""
Metrics captured after a model training/retraining cycle for a specific service.
"""
struct ModelMetrics
    service::Symbol
    timestamp::Float64
    mode::Symbol             # :cold_start, :hybrid
    n_unsupervised::Int
    n_feedback_tp::Int
    n_feedback_fp::Int
    alpha::Float32
    fp_suppression_rate::Float32
end

"""
Parsed IPv4 or IPv6 CIDR range for fast O(1) whitelist membership checks.
"""
struct CIDRRange
    network::UInt128
    mask::UInt128
    is_v6::Bool
end

function CIDRRange(cidr::AbstractString)
    parts = split(strip(cidr), '/')
    ip = parse(IPAddr, parts[1])
    if ip isa IPv4
        prefix = length(parts) == 2 ? parse(Int, parts[2]) : 32
        (0 <= prefix <= 32) || throw(ArgumentError("Invalid IPv4 CIDR prefix: $cidr"))
        mask32 = prefix == 0 ? UInt32(0) : (~UInt32(0)) << (32 - prefix)
        net = UInt128(ip.host & mask32)
        return CIDRRange(net, UInt128(mask32), false)
    else
        prefix = length(parts) == 2 ? parse(Int, parts[2]) : 128
        (0 <= prefix <= 128) || throw(ArgumentError("Invalid IPv6 CIDR prefix: $cidr"))
        mask128 = prefix == 0 ? UInt128(0) : (~UInt128(0)) << (128 - prefix)
        net = ip.host & mask128
        return CIDRRange(net, mask128, true)
    end
end

@inline function ip_in_cidr(ip::IPv4, range::CIDRRange)::Bool
    range.is_v6 && return false
    return (UInt128(ip.host) & range.mask) == range.network
end

@inline function ip_in_cidr(ip::IPv6, range::CIDRRange)::Bool
    !range.is_v6 && return false
    return (ip.host & range.mask) == range.network
end

"""
Return true if two CIDR ranges overlap (same IP family and share at least one address).
"""
@inline function cidr_overlaps(a::CIDRRange, b::CIDRRange)::Bool
    a.is_v6 == b.is_v6 || return false
    common_mask = a.mask & b.mask
    return (a.network & common_mask) == (b.network & common_mask)
end

end # module Types
