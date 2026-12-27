using Test
using MLBan

include("helpers.jl")

@testset "MLBan Multi-Service Test Suite" begin
    include("test_tailer.jl")
    include("test_parser.jl")
    include("test_ssh_smtp_parsers.jl")
    include("test_ftp_parser_behavior.jl")
    include("test_vpn_parser_behavior.jl")
    include("test_config_storage.jl")
    include("test_features.jl")
    include("test_models.jl")
    include("test_sequence_models.jl")
    include("test_poisoning.jl")
    include("test_evasion.jl")
    include("test_detection_behavior.jl")
    include("test_ssh_smtp_behavior.jl")
    include("test_geoip_intel.jl")
    include("test_alerts.jl")
    include("test_actuator.jl")
    include("test_crowdsec.jl")
    include("test_cluster.jl")
    include("test_webui.jl")
    include("test_multitenancy.jl")
    include("test_enterprise_audit.jl")
    include("test_plugins.jl")
    include("test_rest_api.jl")
    include("test_cli.jl")
    include("test_explain.jl")
    include("test_metrics.jl")
    if get(ENV, "MLBAN_BENCH", "0") == "1"
        include("benchmark_latency.jl")
    end
end
