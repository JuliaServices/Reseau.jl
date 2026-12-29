# Julia 1.10's AArch64 package images at -O0/-O1 can discard the status
# of an exclusive store (stlxr wzr). A failed lock update then looks like
# success. Compile from source in that configuration so the retry survives.
if Sys.ARCH === :aarch64 && Base.VERSION < v"1.11-" &&
        Base.JLOptions().opt_level < 2 && Base.JLOptions().use_pkgimages == 1
    __precompile__(false)
end

"""
    Reseau

Root module for Reseau's networking transport stack.

The primary public entrypoints are `TCP`, `UDP`, `TLS`, and `Reseau.Unix`.
"""
module Reseau

export TCP, TLS, UDP

include("0_compat.jl")
include("1_socket_ops.jl")
include("2_iopoll.jl")
include("3_netcommon.jl")
include("3_tcp.jl")
include("3_unix.jl")
include("3_udp.jl")
include("4_host_resolvers.jl")
include("5_socks.jl")
include("5_tls.jl")
include("6_precompile_workload.jl")

end
