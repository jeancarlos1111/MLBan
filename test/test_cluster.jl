using Test
using JSON3
using MLBan
using MLBan.Types
using MLBan.Config
using MLBan.Storage
using MLBan.Cluster
using MLBan.Daemon

@testset "Multi-Host Cluster (Edge Agent + Central Collector)" begin
    @testset "HMAC-SHA256 Request Signing & Replay Guard" begin
        secret = "super-secret-cluster-key"
        body = """{"node_id":"edge-1","decisions":[]}"""
        now_ts = 1_765_000_000.0
        ts_str = string(round(Int64, now_ts))
        sig = sign_cluster_payload(secret, "edge-1", ts_str, body)

        hdrs = Dict(
            "x-mlban-node" => "edge-1",
            "x-mlban-timestamp" => ts_str,
            "x-mlban-signature" => sig,
        )
        ok, err = verify_cluster_signature(secret, hdrs, body; now_ts=now_ts)
        @test ok && isempty(err)

        # Tampered body rejected
        ok_t, err_t = verify_cluster_signature(secret, hdrs, body * " "; now_ts=now_ts)
        @test !ok_t && err_t == "invalid_signature"

        # Stale timestamp rejected (anti-replay)
        ok_old, err_old = verify_cluster_signature(secret, hdrs, body; now_ts=now_ts + 999.0, max_skew_sec=60.0)
        @test !ok_old && err_old == "timestamp_skew_exceeded"
    end

    @testset "End-to-End 1 Collector + 2 Agents Fleet Ban & Unban Propagation" begin
        secret = "test-fleet-secret-123"

        # 1. Start pure Collector daemon on ephemeral port 0
        col_cluster = ClusterConfig(true, :collector, "collector-1", "", "127.0.0.1", 0, secret, 5.0, 5.0, true, 1, 0.90f0, 3600.0, 600.0, true, 300.0)
        col_cfg = MLBanConfig(
            Dict{Symbol,ServiceConfig}(),
            DaemonConfig("/tmp/mlban_col_test.sock", ":memory:", "/tmp/mlban_col_models", 30.0),
            default_metrics_config(; enabled=false),
            default_geoip_config(),
            default_intel_policy(),
            default_alerts_config(),
            col_cluster,
            default_webui_config(; enabled=false),
        )
        collector = MLBanDaemon(col_cfg)
        start_cluster!(collector.cluster; start_http_server=true)
        @test collector.cluster.bound_port > 0
        col_url = "http://127.0.0.1:$(collector.cluster.bound_port)"

        # 2. Create two Edge Agents (node-a and node-b) with local SSH pipelines
        function make_agent(nid::String; extra_wl::Vector{CIDRRange}=CIDRRange[])
            base_ssh = default_service_config(:ssh; enabled=true)
            wl = vcat(base_ssh.actuator.whitelist, extra_wl)
            act = ActuatorConfig(:dry_run, "mlban-ssh", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0)
            sc = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, base_ssh.windows, base_ssh.ml, act)
            c_cfg = ClusterConfig(true, :agent, nid, col_url, "127.0.0.1", 0, secret, 5.0, 5.0, true, 1, 0.90f0, 3600.0, 600.0, true, 300.0)
            cfg = MLBanConfig(
                Dict(:ssh => sc),
                DaemonConfig("/tmp/mlban_$(nid)_test.sock", ":memory:", "/tmp/mlban_$(nid)_models", 30.0),
                default_metrics_config(; enabled=false),
                default_geoip_config(),
                default_intel_policy(),
                default_alerts_config(),
                c_cfg,
                default_webui_config(; enabled=false),
            )
            return MLBanDaemon(cfg)
        end

        agent_a = make_agent("edge-a")
        agent_b = make_agent("edge-b"; extra_wl=[CIDRRange("198.51.100.50/32")])

        try
            # Agent A bans attacker 203.0.113.200 locally
            res_ban = handle_control_command!(agent_a, Dict{String,Any}("cmd" => "ban", "service" => "ssh", "ip" => "203.0.113.200"))
            @test res_ban["ok"] == true

            # Agent A syncs to Collector -> Collector records decision, node heartbeat & promotes global_ban
            ok_a, msg_a = sync_agent_once!(agent_a.cluster)
            @test ok_a && msg_a == "ok"

            col_st = handle_control_command!(collector, Dict{String,Any}("cmd" => "cluster-status"))
            @test col_st["ok"] == true && col_st["role"] == "collector"
            @test length(col_st["nodes"]) == 1
            @test col_st["nodes"][1]["node_id"] == "edge-a"

            # Agent B syncs -> receives global_ban and blocks 203.0.113.200 locally!
            ok_b, msg_b = sync_agent_once!(agent_b.cluster)
            @test ok_b && msg_b == "ok"
            @test Actuator.is_currently_banned(agent_b.pipelines[:ssh].actuator, "203.0.113.200")
            @test agent_b.cluster.total_policies_applied == 1

            # Collector publishes global_ban for IP whitelisted on Agent B -> Agent B must NOT ban it
            publish_global_policy!(collector.cluster, "global_ban", :ssh, "198.51.100.50", 0.99, "test_wl_guard")
            ok_b2, _ = sync_agent_once!(agent_b.cluster)
            @test ok_b2
            @test !Actuator.is_currently_banned(agent_b.pipelines[:ssh].actuator, "198.51.100.50")

            # Agent A performs admin unban (FP) -> Collector propagates global_unban -> Agent B unbans & gains immunity!
            res_ub = handle_control_command!(agent_a, Dict{String,Any}("cmd" => "unban", "service" => "ssh", "ip" => "203.0.113.200"))
            @test res_ub["ok"] == true
            @test sync_agent_once!(agent_a.cluster)[1]
            @test sync_agent_once!(agent_b.cluster)[1]
            @test !Actuator.is_currently_banned(agent_b.pipelines[:ssh].actuator, "203.0.113.200")
            st_b = Actuator.ip_actuator_state(agent_b.pipelines[:ssh].actuator, "203.0.113.200")
            @test st_b["immune"] == true

            # Unauthorized agent with wrong secret gets HTTP 401
            bad_agent = make_agent("rogue-node")
            bad_cfg = ClusterConfig(true, :agent, "rogue-node", col_url, "127.0.0.1", 0, "wrong-secret", 5.0, 5.0, true, 1, 0.90f0, 3600.0, 600.0, true, 300.0)
            bad_cm = ClusterManager(bad_cfg, bad_agent.storage)
            ok_bad, err_bad = sync_agent_once!(bad_cm)
            @test !ok_bad && occursin("401", err_bad)
            Storage.close_store!(bad_agent.storage)
        finally
            stop_cluster!(collector.cluster)
            Storage.close_store!(collector.storage)
            Storage.close_store!(agent_a.storage)
            Storage.close_store!(agent_b.storage)
        end
    end
end
