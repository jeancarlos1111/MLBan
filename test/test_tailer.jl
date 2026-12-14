using Test
using MLBan.Tailer

@testset "LogTailer Streaming, Partial Lines & Rotation" begin
    tmpdir = mktempdir()
    try
        # 1. Delayed creation + partial line assembly + CRLF stripping
        p1 = joinpath(tmpdir, "delayed.log")
        t1 = LogTailer(p1; poll_interval_ms=20, start_at_end=false)
        @test isempty(read_new_lines!(t1))

        # Write partial line without newline
        open(p1, "w") do io
            write(io, "first_part")
            flush(io)
        end
        @test isempty(read_new_lines!(t1))

        # Complete line + CRLF second line
        open(p1, "a") do io
            write(io, "_second_part\nline_crlf\r\n")
            flush(io)
        end
        lines = read_new_lines!(t1)
        @test lines == ["first_part_second_part", "line_crlf"]
        @test isempty(read_new_lines!(t1))

        # 2. start_at_end=true skips pre-existing content
        p2 = joinpath(tmpdir, "existing.log")
        write(p2, "old_line_1\nold_line_2\n")
        t2 = LogTailer(p2; poll_interval_ms=20, start_at_end=true)
        @test isempty(read_new_lines!(t2))
        open(p2, "a") do io
            write(io, "fresh_line\n")
            flush(io)
        end
        @test read_new_lines!(t2) == ["fresh_line"]

        # 3. Log rotation by rename (new inode)
        rotated = joinpath(tmpdir, "existing.log.1")
        mv(p2, rotated)
        write(p2, "after_inode_rotate_1\nafter_inode_rotate_2\n")
        @test read_new_lines!(t2) == ["after_inode_rotate_1", "after_inode_rotate_2"]

        # 4. Log rotation by copytruncate (smaller file size, same inode)
        # First write enough bytes so offset is large
        open(p2, "a") do io
            write(io, repeat("x", 200) * "\n")
            flush(io)
        end
        @test length(read_new_lines!(t2)) == 1
        # Truncate in place and write short new line
        open(p2, "w") do io
            write(io, "after_truncate\n")
            flush(io)
        end
        @test read_new_lines!(t2) == ["after_truncate"]
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
