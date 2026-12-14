#!/usr/bin/env julia
# Compile MLBan into a standalone native app bundle (default, zero Julia required on target)
# or an optional PackageCompiler sysimage for source/dev setups.
#
# Defaults (standalone production binary):
#   --target=all --mode=app (incremental=true, inherits official portable Julia sysimage target, ~2-5 min)
#
# Produces two executables sharing a single sysimage & lib/ directory:
#   <out>/bin/mlban   (CLI)
#   <out>/bin/mlband  (Daemon)
#
# Usage:
#   julia --project=. scripts/compile_sysimage.jl [out_dir]                    # standalone app (fast incremental)
#   julia --project=. scripts/compile_sysimage.jl --non-incremental --portable # full rebuild from scratch
#   julia --project=. scripts/compile_sysimage.jl --mode=sysimage              # full sysimage (dev/source)
#   julia --project=. scripts/compile_sysimage.jl --target=cli                 # fast CLI-only sysimage (~30-45s)

using PackageCompiler

function parse_build_args(args::Vector{String})
    target = :all
    mode = :app
    incremental = true
    cpu_target::Union{String,Nothing} = nothing
    out_path = ""
    mode_explicit = false

    for arg in args
        if startswith(arg, "--target=")
            target = Symbol(lowercase(SubString(arg, 10)))
        elseif startswith(arg, "--mode=")
            mode = Symbol(lowercase(SubString(arg, 8)))
            mode_explicit = true
        elseif arg == "--non-incremental"
            incremental = false
        elseif arg == "--incremental"
            incremental = true
        elseif arg == "--portable" || arg == "--cpu-target=portable"
            cpu_target = PackageCompiler.default_app_cpu_target()
        elseif startswith(arg, "--cpu-target=")
            cpu_target = String(SubString(arg, 14))
        elseif !startswith(arg, "-")
            out_path = arg
        end
    end

    if target === :cli && !mode_explicit
        mode = :sysimage
    end

    return (; target, mode, incremental, cpu_target, out_path)
end

function main()
    opts = parse_build_args(ARGS)
    root_dir = abspath(joinpath(@__DIR__, ".."))

    if opts.target === :cli
        opts.mode === :sysimage || error("--target=cli supports --mode=sysimage (use --target=all --mode=app for standalone app)")
        out = isempty(opts.out_path) ? joinpath(root_dir, "build", "mlban_cli_sysimage.so") : abspath(opts.out_path)
        workload = joinpath(@__DIR__, "precompile_cli_workload.jl")
        cpu = something(opts.cpu_target, "native")
        mkpath(dirname(out))
        @info "Compiling lightweight CLI sysimage (JSON3 + Sockets only)" output=out cpu_target=cpu
        create_sysimage(
            [:JSON3];
            sysimage_path=out,
            precompile_execution_file=workload,
            cpu_target=cpu,
        )
        @info "CLI sysimage built successfully" path=out size_mb=round(filesize(out) / 1e6; digits=1)
    elseif opts.target === :all
        workload = joinpath(@__DIR__, "precompile_workload.jl")
        if opts.mode === :app
            out = isempty(opts.out_path) ? joinpath(root_dir, "build", "mlban_app") : abspath(opts.out_path)
            cpu = something(opts.cpu_target, "generic")
            @info "Compiling standalone MLBan app (bin/mlban + bin/mlband)" output=out incremental=opts.incremental cpu_target=cpu
            create_app(
                root_dir,
                out;
                executables=["mlban" => "julia_main", "mlband" => "julia_main_daemon"],
                precompile_execution_file=workload,
                incremental=opts.incremental,
                cpu_target=cpu,
                include_lazy_artifacts=true,
                force=true,
            )
            @info "Standalone app built successfully" path=out executables=["bin/mlban", "bin/mlband"]
        elseif opts.mode === :sysimage
            out = isempty(opts.out_path) ? joinpath(root_dir, "build", "mlban_sysimage.so") : abspath(opts.out_path)
            cpu = something(opts.cpu_target, "native")
            mkpath(dirname(out))
            @info "Compiling full MLBan sysimage (daemon + CLI)" output=out cpu_target=cpu
            create_sysimage(
                [:MLBan];
                sysimage_path=out,
                precompile_execution_file=workload,
                cpu_target=cpu,
            )
            @info "Full sysimage built successfully" path=out size_mb=round(filesize(out) / 1e6; digits=1)
        else
            error("Unsupported --mode=$(opts.mode) (expected 'app' or 'sysimage')")
        end
    else
        error("Unsupported --target=$(opts.target) (expected 'all' or 'cli')")
    end
end

main()
