using Test
using Reseau

const TLHC = Reseau.TLS
const _TLS_CERT_PATH = joinpath(@__DIR__, "resources", "unittests.crt")
const _TLS_KEY_PATH = joinpath(@__DIR__, "resources", "unittests.key")
const _TLS13_TEST_CERT_PEM = read(_TLS_CERT_PATH)
const _TLS13_TEST_KEY_PEM = read(_TLS_KEY_PATH)
const _TLS13_TEST_CERT_DER = TLHC._tls13_openssl_certificate_der(_TLS13_TEST_CERT_PEM)
const _TLS13_TEST_NO_IDENTITY_CONFIG = TLHC.Config()
const _TLS13_TEST_IDENTITY_CONFIG = TLHC.Config(cert_file = _TLS_CERT_PATH, key_file = _TLS_KEY_PATH)
const _TLS13_TEST_CLIENT_X25519_PRIVATE_KEY = UInt8[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee,
    0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66,
]
const _TLS13_TEST_SERVER_X25519_PRIVATE_KEY = UInt8[
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
    0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
    0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28,
    0x19, 0x0a, 0xfb, 0xec, 0xdd, 0xce, 0xbf, 0xa0,
]
const _TLS13_TEST_CLIENT_P256_PRIVATE_KEY = UInt8[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
]
const _TLS13_TEST_SERVER_P256_PRIVATE_KEY = UInt8[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
]

mutable struct _HandshakeMessageFlightIO
    inbound::Vector{Vector{UInt8}}
    inbound_pos::Int
    outbound::Vector{Vector{UInt8}}
end

_HandshakeMessageFlightIO() = _HandshakeMessageFlightIO(Vector{UInt8}[], 1, Vector{UInt8}[])
_HandshakeMessageFlightIO(inbound::Vector{Vector{UInt8}}) = _HandshakeMessageFlightIO(inbound, 1, Vector{UInt8}[])

@inline function TLHC._remaining_handshake_messages(io::_HandshakeMessageFlightIO)::Int
    return length(io.inbound) - io.inbound_pos + 1
end

@inline function TLHC._write_handshake_bytes!(io::_HandshakeMessageFlightIO, raw::Vector{UInt8})::Nothing
    push!(io.outbound, raw)
    return nothing
end

@inline function TLHC._tls13_send_dummy_change_cipher_spec!(::_HandshakeMessageFlightIO)::Nothing
    return nothing
end

@inline function TLHC._tls13_on_handshake_keys!(::_HandshakeMessageFlightIO, _state)::Nothing
    return nothing
end

@inline function TLHC._tls13_on_server_finished!(::_HandshakeMessageFlightIO, _state)::Nothing
    return nothing
end

@inline function TLHC._tls13_on_client_finished!(::_HandshakeMessageFlightIO, _state)::Nothing
    return nothing
end

function TLHC._read_handshake_bytes!(io::_HandshakeMessageFlightIO)::Vector{UInt8}
    io.inbound_pos <= length(io.inbound) || throw(EOFError("tls13 handshake queue exhausted"))
    raw = io.inbound[io.inbound_pos]
    io.inbound_pos += 1
    return raw
end

function _tls13_generate_test_ec_pkey(curve_name::AbstractString)::Ptr{Cvoid}
    nid = ccall((:OBJ_sn2nid, TLHC._LIBCRYPTO_PATH), Cint, (Cstring,), curve_name)
    nid > 0 || error("expected named curve NID for $curve_name")
    ec_key = Ptr{Cvoid}(C_NULL)
    pkey = Ptr{Cvoid}(C_NULL)
    try
        ec_key = ccall((:EC_KEY_new_by_curve_name, TLHC._LIBCRYPTO_PATH), Ptr{Cvoid}, (Cint,), nid)
        TLHC._openssl_require_nonnull(ec_key, "EC_KEY_new_by_curve_name($curve_name)")
        TLHC._openssl_require_ok(ccall((:EC_KEY_generate_key, TLHC._LIBCRYPTO_PATH), Cint, (Ptr{Cvoid},), ec_key), "EC_KEY_generate_key($curve_name)")
        pkey = ccall((:EVP_PKEY_new, TLHC._LIBCRYPTO_PATH), Ptr{Cvoid}, ())
        TLHC._openssl_require_nonnull(pkey, "EVP_PKEY_new")
        TLHC._openssl_require_ok(ccall((:EVP_PKEY_set1_EC_KEY, TLHC._LIBCRYPTO_PATH), Cint, (Ptr{Cvoid}, Ptr{Cvoid}), pkey, ec_key), "EVP_PKEY_set1_EC_KEY($curve_name)")
        out = pkey
        pkey = C_NULL
        return out
    finally
        TLHC._free_evp_pkey!(pkey)
        TLHC._free_ec_key!(ec_key)
    end
end

function _tls13_psk_client_hello(;
    cipher_suite::UInt16 = TLHC._TLS13_AES_128_GCM_SHA256_ID,
    binder_len::Int = 32,
    supported_curves::Vector{UInt16} = UInt16[TLHC._TLS_GROUP_X25519],
)
    msg = TLHC._ClientHelloMsg()
    msg.vers = TLHC.TLS1_2_VERSION
    msg.random = collect(UInt8(0x00):UInt8(0x1f))
    msg.session_id = UInt8[0xaa, 0xbb, 0xcc, 0xdd]
    msg.cipher_suites = UInt16[cipher_suite]
    msg.compression_methods = UInt8[TLHC._TLS_COMPRESSION_NONE]
    msg.server_name = "localhost"
    msg.alpn_protocols = ["h2"]
    msg.supported_versions = UInt16[TLHC.TLS1_3_VERSION]
    msg.supported_curves = copy(supported_curves)
    msg.key_shares = [TLHC._TLSKeyShare(0x001d, UInt8[0x01, 0x02, 0x03, 0x04])]
    msg.psk_modes = UInt8[TLHC._TLS_PSK_MODE_DHE]
    msg.psk_identities = [TLHC._TLSPSKIdentity(UInt8[0x50, 0x51, 0x52], 0x01020304)]
    msg.psk_binders = [zeros(UInt8, binder_len)]
    return msg
end

function _tls13_psk_server_hello(
    session_id::Vector{UInt8};
    cipher_suite::UInt16 = TLHC._TLS13_AES_128_GCM_SHA256_ID,
    group::UInt16 = 0x001d,
    selected_identity_present::Bool = true,
)
    msg = TLHC._ServerHelloMsg()
    msg.vers = TLHC.TLS1_2_VERSION
    msg.random = collect(UInt8(0x80):UInt8(0x9f))
    msg.session_id = copy(session_id)
    msg.cipher_suite = cipher_suite
    msg.compression_method = TLHC._TLS_COMPRESSION_NONE
    msg.supported_version = TLHC.TLS1_3_VERSION
    msg.server_share = TLHC._TLSKeyShare(group, UInt8[0x05, 0x06, 0x07, 0x08])
    msg.selected_identity_present = selected_identity_present
    msg.selected_identity = UInt16(0)
    return msg
end

function _tls13_server_share_and_secret(client_share::TLHC._TLSKeyShare)
    if client_share.group == TLHC._TLS_GROUP_X25519
        return TLHC._tls13_openssl_x25519_server_share_and_secret(client_share.data, _TLS13_TEST_SERVER_X25519_PRIVATE_KEY)
    end
    if client_share.group == TLHC._TLS_GROUP_SECP256R1
        return TLHC._tls_openssl_ec_server_share_and_secret(
            TLHC.P256,
            client_share.data,
            _TLS13_TEST_SERVER_P256_PRIVATE_KEY,
        )
    end
    error("unsupported test key-share group $(string(client_share.group, base = 16))")
end

function _tls13_openssl_key_share_provider(; include_p256::Bool = false)
    return include_p256 ?
        TLHC._TLS13OpenSSLKeyShareProvider(
            fixed_x25519_private_key = _TLS13_TEST_CLIENT_X25519_PRIVATE_KEY,
            fixed_p256_private_key = _TLS13_TEST_CLIENT_P256_PRIVATE_KEY,
        ) :
        TLHC._TLS13OpenSSLKeyShareProvider(
            fixed_x25519_private_key = _TLS13_TEST_CLIENT_X25519_PRIVATE_KEY,
        )
end

@inline _tls13_certificate_verifier() = TLHC._TLS13OpenSSLCertificateVerifier()

function _tls13_psk_handshake_state(
    client_hello::TLHC._ClientHelloMsg,
    psk::AbstractVector{UInt8};
    key_share_provider = _tls13_openssl_key_share_provider(),
)
    cipher_suite = client_hello.cipher_suites[1]
    state = TLHC._TLS13ClientHandshakeState(client_hello, cipher_suite, key_share_provider, _tls13_certificate_verifier())
    psk_cipher_spec = TLHC._tls13_cipher_spec(cipher_suite)
    psk_cipher_spec === nothing && error("unsupported TLS 1.3 cipher suite $(string(cipher_suite, base = 16))")
    state.psk = Vector{UInt8}(psk)
    state.has_psk = true
    state.psk_cipher_suite = cipher_suite
    state.psk_cipher_spec = psk_cipher_spec
    return state
end

function _compute_tls13_psk_server_flight(
    client_hello::TLHC._ClientHelloMsg,
    psk::Vector{UInt8};
    key_share_provider = _tls13_openssl_key_share_provider(),
)
    TLHC._tls13_prepare_initial_client_hello!(key_share_provider, client_hello)
    cipher_suite = client_hello.cipher_suites[1]
    cipher_spec = TLHC._tls13_cipher_spec(cipher_suite)::TLHC._TLS13CipherSpec
    hash_kind = cipher_spec.hash_kind

    early_secret = TLHC._tls13_early_secret(hash_kind, psk)
    binder_key = TLHC._tls13_resumption_binder_key(early_secret)
    binder_transcript = TLHC._TranscriptHash(hash_kind; buffer_handshake = false)
    TLHC._transcript_update!(binder_transcript, TLHC._marshal_client_hello_without_binders(client_hello))
    binder = TLHC._tls13_finished_verify_data(hash_kind, binder_key, binder_transcript)
    TLHC._update_client_hello_binders!(client_hello, [binder])

    client_bytes = TLHC._marshal_handshake_message(client_hello)
    client_share = client_hello.key_shares[1]::TLHC._TLSKeyShare
    server_share_result = _tls13_server_share_and_secret(client_share)
    server_hello = _tls13_psk_server_hello(client_hello.session_id; cipher_suite, group = server_share_result.group)
    server_hello.server_share = TLHC._TLSKeyShare(server_share_result.group, copy(server_share_result.share_data))
    server_hello_bytes = TLHC._marshal_handshake_message(server_hello)

    transcript = TLHC._TranscriptHash(hash_kind)
    TLHC._transcript_update!(transcript, client_bytes)
    TLHC._transcript_update!(transcript, server_hello_bytes)

    handshake_secret = TLHC._tls13_handshake_secret(early_secret, server_share_result.secret)
    client_handshake_traffic_secret = TLHC._tls13_client_handshake_traffic_secret(handshake_secret, transcript)
    server_handshake_traffic_secret = TLHC._tls13_server_handshake_traffic_secret(handshake_secret, transcript)

    encrypted_extensions = TLHC._EncryptedExtensionsMsg()
    encrypted_extensions.alpn_protocol = "h2"
    encrypted_extensions_bytes = TLHC._marshal_handshake_message(encrypted_extensions)
    TLHC._transcript_update!(transcript, encrypted_extensions_bytes)

    server_finished = TLHC._FinishedMsg(TLHC._tls13_finished_verify_data(cipher_spec, server_handshake_traffic_secret, transcript))
    server_finished_bytes = TLHC._marshal_handshake_message(server_finished)
    TLHC._transcript_update!(transcript, server_finished_bytes)

    client_finished = TLHC._FinishedMsg(TLHC._tls13_finished_verify_data(cipher_spec, client_handshake_traffic_secret, transcript))
    client_finished_bytes = TLHC._marshal_handshake_message(client_finished)

    master_secret = TLHC._tls13_master_secret(handshake_secret)
    client_application_traffic_secret = TLHC._tls13_client_application_traffic_secret(master_secret, transcript)
    server_application_traffic_secret = TLHC._tls13_server_application_traffic_secret(master_secret, transcript)
    exporter_master_secret = TLHC._tls13_exporter_secret_for_test(TLHC._tls13_exporter_master_secret(master_secret, transcript))

    ticket = TLHC._NewSessionTicketMsgTLS13()
    ticket.lifetime = 0x00015180
    ticket.age_add = 0x05060708
    ticket.nonce = UInt8[0x90, 0x91]
    ticket.label = UInt8[0xa0, 0xa1, 0xa2]
    ticket.max_early_data = 0x0b0c0d0e
    ticket_bytes = TLHC._marshal_handshake_message(ticket)

    return (
        inbound = [server_hello_bytes, encrypted_extensions_bytes, server_finished_bytes, ticket_bytes],
        client_bytes = client_bytes,
        client_finished_bytes = client_finished_bytes,
        client_handshake_traffic_secret = client_handshake_traffic_secret,
        server_handshake_traffic_secret = server_handshake_traffic_secret,
        client_application_traffic_secret = client_application_traffic_secret,
        server_application_traffic_secret = server_application_traffic_secret,
        exporter_master_secret = exporter_master_secret,
        ticket = ticket,
    )
end

function _tls13_cert_client_hello(; supported_curves::Vector{UInt16} = UInt16[0x001d], session_id::Vector{UInt8} = UInt8[0xba, 0xdb, 0xee, 0xf0])
    msg = TLHC._ClientHelloMsg()
    msg.vers = TLHC.TLS1_2_VERSION
    msg.random = collect(UInt8(0x20):UInt8(0x3f))
    msg.session_id = copy(session_id)
    msg.cipher_suites = UInt16[TLHC._TLS13_AES_128_GCM_SHA256_ID]
    msg.compression_methods = UInt8[TLHC._TLS_COMPRESSION_NONE]
    msg.server_name = "localhost"
    msg.alpn_protocols = ["h2"]
    msg.supported_versions = UInt16[TLHC.TLS1_3_VERSION]
    msg.supported_curves = copy(supported_curves)
    msg.supported_signature_algorithms = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256]
    msg.supported_signature_algorithms_cert = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256]
    return msg
end

function _tls13_certificate_server_hello(session_id::Vector{UInt8}, group::UInt16, server_share_data::Vector{UInt8})
    msg = TLHC._ServerHelloMsg()
    msg.vers = TLHC.TLS1_2_VERSION
    msg.random = collect(UInt8(0x60):UInt8(0x7f))
    msg.session_id = copy(session_id)
    msg.cipher_suite = TLHC._TLS13_AES_128_GCM_SHA256_ID
    msg.compression_method = TLHC._TLS_COMPRESSION_NONE
    msg.supported_version = TLHC.TLS1_3_VERSION
    msg.server_share = TLHC._TLSKeyShare(group, copy(server_share_data))
    return msg
end

function _tls13_hello_retry_request(session_id::Vector{UInt8}, selected_group::UInt16, cookie::Vector{UInt8})
    msg = TLHC._ServerHelloMsg()
    msg.vers = TLHC.TLS1_2_VERSION
    msg.random = copy(TLHC._HELLO_RETRY_REQUEST_RANDOM)
    msg.session_id = copy(session_id)
    msg.cipher_suite = TLHC._TLS13_AES_128_GCM_SHA256_ID
    msg.compression_method = TLHC._TLS_COMPRESSION_NONE
    msg.supported_version = TLHC.TLS1_3_VERSION
    msg.cookie = copy(cookie)
    msg.selected_group = selected_group
    return msg
end

function _tls13_server_certificate()
    msg = TLHC._CertificateMsgTLS13()
    msg.certificates = [copy(_TLS13_TEST_CERT_DER)]
    return msg
end

function _tls13_server_certificate_request()
    msg = TLHC._CertificateRequestMsgTLS13()
    msg.supported_signature_algorithms = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256]
    msg.supported_signature_algorithms_cert = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256]
    return msg
end

function _compute_tls13_real_certificate_server_flight(
    client_hello::TLHC._ClientHelloMsg;
    hello_retry::Bool = false,
    certificate_request::Union{Nothing, TLHC._CertificateRequestMsgTLS13} = nothing,
    key_share_provider = _tls13_openssl_key_share_provider(include_p256 = hello_retry),
)
    TLHC._tls13_prepare_initial_client_hello!(key_share_provider, client_hello)
    client_hello_bytes = TLHC._marshal_handshake_message(client_hello)
    outbound = [client_hello_bytes]
    inbound = Vector{UInt8}[]
    transcript = TLHC._TranscriptHash(TLHC._HASH_SHA256)
    TLHC._transcript_update!(transcript, client_hello_bytes)

    if hello_retry
        hrr = _tls13_hello_retry_request(client_hello.session_id, TLHC._TLS_GROUP_SECP256R1, UInt8[0xa1, 0xa2, 0xa3])
        hrr_bytes = TLHC._marshal_handshake_message(hrr)
        push!(inbound, hrr_bytes)
        TLHC._tls13_process_hello_retry_request!(key_share_provider, client_hello, hrr)
        transcript = TLHC._TranscriptHash(TLHC._HASH_SHA256)
        TLHC._transcript_update!(transcript, TLHC._tls13_message_hash_frame(TLHC._hash_data(TLHC._HASH_SHA256, client_hello_bytes)))
        TLHC._transcript_update!(transcript, hrr_bytes)
        retry_client_hello_bytes = TLHC._marshal_handshake_message(client_hello)
        TLHC._transcript_update!(transcript, retry_client_hello_bytes)
        push!(outbound, retry_client_hello_bytes)
    end

    client_share = client_hello.key_shares[1]::TLHC._TLSKeyShare
    server_share_result = _tls13_server_share_and_secret(client_share)
    server_hello = _tls13_certificate_server_hello(client_hello.session_id, server_share_result.group, copy(server_share_result.share_data))

    server_hello_bytes = TLHC._marshal_handshake_message(server_hello)
    push!(inbound, server_hello_bytes)
    TLHC._transcript_update!(transcript, server_hello_bytes)

    early_secret = TLHC._tls13_early_secret(TLHC._HASH_SHA256, nothing)
    handshake_secret = TLHC._tls13_handshake_secret(early_secret, server_share_result.secret)
    client_handshake_traffic_secret = TLHC._tls13_client_handshake_traffic_secret(handshake_secret, transcript)
    server_handshake_traffic_secret = TLHC._tls13_server_handshake_traffic_secret(handshake_secret, transcript)

    encrypted_extensions = TLHC._EncryptedExtensionsMsg()
    encrypted_extensions.alpn_protocol = "h2"
    encrypted_extensions_bytes = TLHC._marshal_handshake_message(encrypted_extensions)
    push!(inbound, encrypted_extensions_bytes)
    TLHC._transcript_update!(transcript, encrypted_extensions_bytes)

    cert_req = certificate_request
    if cert_req !== nothing
        cert_req_bytes = TLHC._marshal_handshake_message(cert_req)
        push!(inbound, cert_req_bytes)
        TLHC._transcript_update!(transcript, cert_req_bytes)
    end

    certificate = _tls13_server_certificate()
    certificate_bytes = TLHC._marshal_handshake_message(certificate)
    push!(inbound, certificate_bytes)
    TLHC._transcript_update!(transcript, certificate_bytes)

    signed_message = TLHC._tls13_signed_message(TLHC._TLS13_SERVER_SIGNATURE_CONTEXT, transcript)
    certificate_verify = TLHC._CertificateVerifyMsg(
        TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
        TLHC._tls13_openssl_sign_from_pem(TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256, signed_message, _TLS13_TEST_KEY_PEM),
    )
    certificate_verify_bytes = TLHC._marshal_handshake_message(certificate_verify)
    push!(inbound, certificate_verify_bytes)
    TLHC._transcript_update!(transcript, certificate_verify_bytes)

    server_finished = TLHC._FinishedMsg(TLHC._tls13_finished_verify_data(TLHC._TLS13_AES_128_GCM_SHA256, server_handshake_traffic_secret, transcript))
    server_finished_bytes = TLHC._marshal_handshake_message(server_finished)
    push!(inbound, server_finished_bytes)
    TLHC._transcript_update!(transcript, server_finished_bytes)

    transcript_for_client = TLHC._TranscriptHash(TLHC._HASH_SHA256)
    transcript_bytes = TLHC._transcript_buffered_bytes(transcript)::Vector{UInt8}
    TLHC._transcript_update!(transcript_for_client, transcript_bytes)

    client_certificate_bytes = nothing
    if cert_req !== nothing
        client_certificate_bytes = TLHC._marshal_certificate_tls13(TLHC._CertificateMsgTLS13())
        TLHC._transcript_update!(transcript_for_client, client_certificate_bytes)
        push!(outbound, client_certificate_bytes)
    end

    client_finished = TLHC._FinishedMsg(TLHC._tls13_finished_verify_data(TLHC._TLS13_AES_128_GCM_SHA256, client_handshake_traffic_secret, transcript_for_client))
    client_finished_bytes = TLHC._marshal_handshake_message(client_finished)
    push!(outbound, client_finished_bytes)

    master_secret = TLHC._tls13_master_secret(handshake_secret)
    client_application_traffic_secret = TLHC._tls13_client_application_traffic_secret(master_secret, transcript)
    server_application_traffic_secret = TLHC._tls13_server_application_traffic_secret(master_secret, transcript)
    exporter_master_secret = TLHC._tls13_exporter_secret_for_test(TLHC._tls13_exporter_master_secret(master_secret, transcript))

    ticket = TLHC._NewSessionTicketMsgTLS13()
    ticket.lifetime = 0x00015180
    ticket.age_add = 0x05060708
    ticket.nonce = UInt8[0x90, 0x91]
    ticket.label = UInt8[0xa0, 0xa1, 0xa2]
    ticket.max_early_data = 0x0b0c0d0e
    ticket_bytes = TLHC._marshal_handshake_message(ticket)
    push!(inbound, ticket_bytes)

    return (
        inbound = inbound,
        outbound = outbound,
        client_handshake_traffic_secret = client_handshake_traffic_secret,
        server_handshake_traffic_secret = server_handshake_traffic_secret,
        client_application_traffic_secret = client_application_traffic_secret,
        server_application_traffic_secret = server_application_traffic_secret,
        exporter_master_secret = exporter_master_secret,
        ticket = ticket,
        certificate_request = cert_req,
        certificate = certificate,
        certificate_verify = certificate_verify,
    )
end

@testset "TLS 1.3 client handshake phases 2-4" begin
    @testset "OpenSSL identifiers match the bundled libcrypto" begin
        # The identifiers are constants in the source. The library the tests run
        # against must report the same number for each name.
        nid(name) = ccall((:OBJ_sn2nid, TLHC._LIBCRYPTO_PATH), Cint, (Cstring,), name)
        @test nid("X25519") == TLHC._X25519_PKEY_ID
        @test nid("ED25519") == TLHC._ED25519_PKEY_ID
        @test nid("prime256v1") == TLHC._P256_GROUP_NID
        @test nid("secp384r1") == TLHC._P384_GROUP_NID
        @test nid("secp521r1") == TLHC._P521_GROUP_NID
    end

    @testset "OpenSSL primitive helpers cover the real provider path" begin
        client_pkey = TLHC._tls13_x25519_private_key_from_bytes(_TLS13_TEST_CLIENT_X25519_PRIVATE_KEY)
        client_secret = UInt8[]
        server_secret = UInt8[]
        client_p256_pkey = Ptr{Cvoid}(C_NULL)
        client_p256_secret = UInt8[]
        server_p256_secret = UInt8[]
        p256_cert_pkey = Ptr{Cvoid}(C_NULL)
        p384_cert_pkey = Ptr{Cvoid}(C_NULL)
        p521_cert_pkey = Ptr{Cvoid}(C_NULL)
        pubkey = Ptr{Cvoid}(C_NULL)
        try
            client_share = TLHC._tls13_x25519_public_key(client_pkey)
            x25519_result = TLHC._tls13_openssl_x25519_server_share_and_secret(client_share, _TLS13_TEST_SERVER_X25519_PRIVATE_KEY)
            server_secret = x25519_result.secret
            client_secret = TLHC._tls13_x25519_shared_secret(client_pkey, x25519_result.share_data)
            @test x25519_result.group == TLHC._TLS_GROUP_X25519
            @test length(client_share) == length(x25519_result.share_data) == 32
            @test length(client_secret) == length(server_secret) == 32
            @test client_secret == x25519_result.secret
            padded = zeros(UInt8, 64)
            padded[1:2:end] = x25519_result.share_data
            from_view = TLHC._tls13_x25519_shared_secret(client_pkey, view(padded, 1:2:64))
            try
                @test from_view == client_secret
            finally
                TLHC._securezero!(from_view)
            end
            @test_throws ArgumentError TLHC._tls13_x25519_shared_secret(client_pkey, view(padded, 1:31))

            for peer_point in (
                zeros(UInt8, 32),
                hex2bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            )
                err = try
                    TLHC._tls13_x25519_shared_secret(client_pkey, peer_point)
                    nothing
                catch ex
                    ex
                end
                @test err isa TLHC.TLSError || err isa ArgumentError
            end

            client_p256_pkey = TLHC._tls_ec_private_key_from_bytes(TLHC.P256, _TLS13_TEST_CLIENT_P256_PRIVATE_KEY)
            client_p256_share = TLHC._tls_ec_public_key(TLHC.P256, client_p256_pkey)
            p256_result = TLHC._tls_openssl_ec_server_share_and_secret(
                TLHC.P256,
                client_p256_share,
                _TLS13_TEST_SERVER_P256_PRIVATE_KEY,
            )
            server_p256_secret = p256_result.secret
            client_p256_secret = TLHC._tls_ec_shared_secret(TLHC.P256, client_p256_pkey, p256_result.share_data)
            @test p256_result.group == TLHC._TLS_GROUP_SECP256R1
            @test client_p256_secret == p256_result.secret
            @test_throws ArgumentError TLHC._tls_ec_peer_public_key(
                TLHC.P256,
                vcat(UInt8[0x02], zeros(UInt8, 32)),
            )

            for (group, public_key_length, coordinate_length) in (
                (TLHC.P384, 97, 48),
                (TLHC.P521, 133, 66),
            )
                client_pkey_nist = TLHC._tls_ec_generate_private_key(group)
                server_pkey_nist = TLHC._tls_ec_generate_private_key(group)
                client_secret_nist = UInt8[]
                server_secret_nist = UInt8[]
                try
                    client_share_nist = TLHC._tls_ec_public_key(group, client_pkey_nist)
                    server_share_nist = TLHC._tls_ec_public_key(group, server_pkey_nist)
                    client_secret_nist = TLHC._tls_ec_shared_secret(group, client_pkey_nist, server_share_nist)
                    server_secret_nist = TLHC._tls_ec_shared_secret(group, server_pkey_nist, client_share_nist)
                    @test length(client_share_nist) == public_key_length
                    @test length(server_share_nist) == public_key_length
                    @test client_secret_nist == server_secret_nist
                    @test_throws ArgumentError TLHC._tls_ec_peer_public_key(
                        group,
                        vcat(UInt8[0x02], zeros(UInt8, coordinate_length)),
                    )
                finally
                    TLHC._free_evp_pkey!(client_pkey_nist)
                    TLHC._free_evp_pkey!(server_pkey_nist)
                    TLHC._securezero!(client_secret_nist)
                    TLHC._securezero!(server_secret_nist)
                end
            end

            p256_cert_pkey = _tls13_generate_test_ec_pkey("prime256v1")
            p384_cert_pkey = _tls13_generate_test_ec_pkey("secp384r1")
            p521_cert_pkey = _tls13_generate_test_ec_pkey("secp521r1")
            offered_ecdsa = UInt16[
                TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
                TLHC._TLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
                TLHC._TLS_SIGNATURE_ECDSA_SECP521R1_SHA512,
            ]
            @test TLHC._tls13_ec_group_curve_nid(p256_cert_pkey) == TLHC._P256_GROUP_NID
            @test TLHC._tls13_ec_group_curve_nid(p384_cert_pkey) == TLHC._P384_GROUP_NID
            @test TLHC._tls13_ec_group_curve_nid(p521_cert_pkey) == TLHC._P521_GROUP_NID
            @test TLHC._tls_select_signature_algorithm(p256_cert_pkey, offered_ecdsa) == TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256
            @test TLHC._tls_select_signature_algorithm(p384_cert_pkey, offered_ecdsa) == TLHC._TLS_SIGNATURE_ECDSA_SECP384R1_SHA384
            @test TLHC._tls_select_signature_algorithm(p521_cert_pkey, offered_ecdsa) == TLHC._TLS_SIGNATURE_ECDSA_SECP521R1_SHA512
            # Go's selectSignatureScheme: no usable scheme is a negotiation outcome, not an error.
            @test TLHC._tls_select_signature_algorithm(
                p384_cert_pkey,
                UInt16[TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256],
            ) === nothing
            rsa_cert_pkey = (TLHC._tls_local_identity(_TLS13_TEST_IDENTITY_CONFIG; is_server = false)::TLHC._TLSLocalIdentity).private_key
            try
                # Picked in the peer's preference order, not ours.
                @test TLHC._tls_select_signature_algorithm(
                    rsa_cert_pkey,
                    UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA384, TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256],
                ) == TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA384
                # PKCS#1 v1.5 is not a TLS 1.3 signature scheme.
                @test TLHC._tls_select_signature_algorithm(
                    rsa_cert_pkey,
                    UInt16[TLHC._TLS_SIGNATURE_RSA_PKCS1_SHA256, TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256],
                ) === nothing
            finally
                TLHC._free_evp_pkey!(rsa_cert_pkey)
            end

            signed = collect(UInt8(0x10):UInt8(0x4f))
            signature = TLHC._tls13_openssl_sign_from_pem(TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256, signed, _TLS13_TEST_KEY_PEM)
            pubkey = TLHC._tls_parse_der_certificate_info(_TLS13_TEST_CERT_DER).public_key
            @test TLHC._tls13_openssl_verify_signature(pubkey, TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256, signed, signature)

            bad_signature = copy(signature)
            bad_signature[end] = xor(bad_signature[end], 0xff)
            @test !TLHC._tls13_openssl_verify_signature(pubkey, TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256, signed, bad_signature)
        finally
            TLHC._free_evp_pkey!(client_pkey)
            TLHC._free_evp_pkey!(client_p256_pkey)
            TLHC._free_evp_pkey!(p256_cert_pkey)
            TLHC._free_evp_pkey!(p384_cert_pkey)
            TLHC._free_evp_pkey!(p521_cert_pkey)
            TLHC._securezero!(client_secret)
            TLHC._securezero!(server_secret)
            TLHC._securezero!(client_p256_secret)
            TLHC._securezero!(server_p256_secret)
        end
    end

    @testset "detached PSK client handshake mirrors Go-style sequencing" begin
        psk = UInt8[0x41, 0x42, 0x43, 0x44, 0x45, 0x46]

        expected_client_hello = _tls13_psk_client_hello()
        expected = _compute_tls13_psk_server_flight(expected_client_hello, psk)

        state = _tls13_psk_handshake_state(_tls13_psk_client_hello(), psk)
        io = _HandshakeMessageFlightIO(expected.inbound)
        TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)

        @test state.complete
        @test state.using_psk
        @test state.client_protocol == "h2"
        @test state.have_server_hello
        @test !state.have_server_certificate
        @test !state.have_server_certificate_verify
        @test io.outbound == [expected.client_bytes, expected.client_finished_bytes]
        @test state.client_handshake_traffic_secret == expected.client_handshake_traffic_secret
        @test state.server_handshake_traffic_secret == expected.server_handshake_traffic_secret
        @test state.client_application_traffic_secret == expected.client_application_traffic_secret
        @test state.server_application_traffic_secret == expected.server_application_traffic_secret
        @test state.exporter_master_secret == expected.exporter_master_secret
        @test state.peer_new_session_tickets == [expected.ticket]
    end

    @testset "detached PSK SHA-384 handshake exercises the alternate hash schedule" begin
        psk = collect(UInt8(0x41):UInt8(0x70))

        expected_client_hello = _tls13_psk_client_hello(
            cipher_suite = TLHC._TLS13_AES_256_GCM_SHA384_ID,
            binder_len = 48,
        )
        expected = _compute_tls13_psk_server_flight(expected_client_hello, psk)

        state = _tls13_psk_handshake_state(
            _tls13_psk_client_hello(
                cipher_suite = TLHC._TLS13_AES_256_GCM_SHA384_ID,
                binder_len = 48,
            ),
            psk,
        )
        io = _HandshakeMessageFlightIO(expected.inbound)
        TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)

        @test state.complete
        @test state.using_psk
        @test io.outbound == [expected.client_bytes, expected.client_finished_bytes]
        @test state.client_handshake_traffic_secret == expected.client_handshake_traffic_secret
        @test state.server_handshake_traffic_secret == expected.server_handshake_traffic_secret
        @test state.client_application_traffic_secret == expected.client_application_traffic_secret
        @test state.server_application_traffic_secret == expected.server_application_traffic_secret
        @test state.exporter_master_secret == expected.exporter_master_secret
        @test state.peer_new_session_tickets == [expected.ticket]
    end

    @testset "certificate-authenticated client handshake uses real OpenSSL crypto" begin
        client_hello = _tls13_cert_client_hello()
        key_share_provider = _tls13_openssl_key_share_provider()
        expected = _compute_tls13_real_certificate_server_flight(_tls13_cert_client_hello())

        state = TLHC._TLS13ClientHandshakeState(client_hello, TLHC._TLS13_AES_128_GCM_SHA256_ID, key_share_provider, _tls13_certificate_verifier())
        io = _HandshakeMessageFlightIO(expected.inbound)
        TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)

        @test state.complete
        @test !state.using_psk
        @test state.client_protocol == "h2"
        @test state.have_server_certificate
        @test state.have_server_certificate_verify
        @test !state.have_certificate_request
        @test state.server_certificate == expected.certificate
        @test state.server_certificate_verify == expected.certificate_verify
        @test io.outbound == expected.outbound
        @test state.client_handshake_traffic_secret == expected.client_handshake_traffic_secret
        @test state.server_handshake_traffic_secret == expected.server_handshake_traffic_secret
        @test state.client_application_traffic_secret == expected.client_application_traffic_secret
        @test state.server_application_traffic_secret == expected.server_application_traffic_secret
        @test state.exporter_master_secret == expected.exporter_master_secret
        @test state.peer_new_session_tickets == [expected.ticket]
    end

    @testset "HelloRetryRequest and CertificateRequest paths are handled detached" begin
        client_hello = _tls13_cert_client_hello(supported_curves = UInt16[0x001d, 0x0017])
        key_share_provider = _tls13_openssl_key_share_provider(include_p256 = true)
        expected = _compute_tls13_real_certificate_server_flight(
            _tls13_cert_client_hello(supported_curves = UInt16[0x001d, 0x0017]);
            hello_retry = true,
            certificate_request = _tls13_server_certificate_request(),
        )

        state = TLHC._TLS13ClientHandshakeState(client_hello, TLHC._TLS13_AES_128_GCM_SHA256_ID, key_share_provider, _tls13_certificate_verifier())
        io = _HandshakeMessageFlightIO(expected.inbound)
        TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)

        @test state.complete
        @test !state.using_psk
        @test state.have_certificate_request
        @test state.certificate_request == expected.certificate_request
        @test state.have_server_certificate
        @test state.have_server_certificate_verify
        @test io.outbound == expected.outbound
        @test length(io.outbound) == 4
        @test state.peer_new_session_tickets == [expected.ticket]
    end

    @testset "client identity is fetched from the config at CertificateRequest time" begin
        # Mirrors Go's getClientCertificate/SupportsCertificate: the identity is
        # looked up only once the server asks for it, and withheld when the
        # request's signature_algorithms or acceptable CAs cannot use it.
        own_subject = TLHC._tls_parse_der_certificate_info(_TLS13_TEST_CERT_DER).subject_raw  # self-signed
        other_ca = TLHC._tls_parse_der_certificate_info(
            TLHC._tls13_openssl_certificate_der(read(joinpath(@__DIR__, "resources", "native_tls_ca.crt"))),
        ).subject_raw

        function certificate_request_with(;
            signature_algorithms::Vector{UInt16} = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256],
            authorities::Vector{Vector{UInt8}} = Vector{UInt8}[],
        )
            msg = TLHC._CertificateRequestMsgTLS13()
            msg.supported_signature_algorithms = signature_algorithms
            msg.supported_signature_algorithms_cert = copy(signature_algorithms)
            msg.certificate_authorities = authorities
            return msg
        end

        function run_client(config, cert_req)
            expected = _compute_tls13_real_certificate_server_flight(_tls13_cert_client_hello(); certificate_request = cert_req)
            state = TLHC._TLS13ClientHandshakeState(
                _tls13_cert_client_hello(),
                TLHC._TLS13_AES_128_GCM_SHA256_ID,
                _tls13_openssl_key_share_provider(),
                _tls13_certificate_verifier(),
            )
            io = _HandshakeMessageFlightIO(expected.inbound)
            try
                TLHC._client_handshake_tls13!(state, io, config)
                @test state.complete
                @test state.have_certificate_request
                # Snapshot before securezero: the outbound ClientHello aliases state.client_hello_raw.
                outbound = [copy(raw) for raw in io.outbound]
                return expected, outbound, copy(state.client_certificate_chain), state.client_signature_algorithm
            finally
                TLHC._securezero_tls13_client_handshake_state!(state)
            end
        end

        @testset "presented when the request accepts it: $label" for (label, cert_req) in (
            ("no acceptable CAs named", certificate_request_with()),
            ("issued by an acceptable CA", certificate_request_with(authorities = [copy(own_subject)])),
            (
                "peer preference order",
                certificate_request_with(
                    signature_algorithms = UInt16[TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA384, TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA256],
                ),
            ),
        )
            expected, outbound, chain, signature_algorithm = run_client(_TLS13_TEST_IDENTITY_CONFIG, cert_req)
            @test chain == [_TLS13_TEST_CERT_DER]
            @test signature_algorithm == cert_req.supported_signature_algorithms[1]
            # ClientHello, Certificate, CertificateVerify, Finished.
            @test length(outbound) == 4
            certificate = TLHC._unmarshal_certificate_tls13(outbound[2])
            @test certificate !== nothing
            certificate === nothing || @test certificate.certificates == [_TLS13_TEST_CERT_DER]
            verify = TLHC._unmarshal_certificate_verify(outbound[3])
            @test verify !== nothing
            if verify !== nothing
                @test verify.signature_algorithm == signature_algorithm
                # CertificateVerify signs the transcript through the client Certificate.
                transcript = TLHC._TranscriptHash(TLHC._HASH_SHA256)
                TLHC._transcript_update!(transcript, outbound[1])
                for raw in expected.inbound[1:6]
                    TLHC._transcript_update!(transcript, raw)
                end
                TLHC._transcript_update!(transcript, outbound[2])
                signed = TLHC._tls13_signed_message(TLHC._TLS13_CLIENT_SIGNATURE_CONTEXT, transcript)
                pubkey = TLHC._tls_parse_der_certificate_info(_TLS13_TEST_CERT_DER).public_key
                @test TLHC._tls13_openssl_verify_signature(pubkey, verify.signature_algorithm, signed, verify.signature)
            end
        end

        @testset "withheld when the request cannot use it: $label" for (label, cert_req) in (
            ("no usable signature algorithm", certificate_request_with(signature_algorithms = UInt16[TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256])),
            ("not issued by an acceptable CA", certificate_request_with(authorities = [copy(other_ca)])),
        )
            expected, outbound, chain, signature_algorithm = run_client(_TLS13_TEST_IDENTITY_CONFIG, cert_req)
            @test isempty(chain)
            @test signature_algorithm == UInt16(0)
            # An empty Certificate and no CertificateVerify: byte-for-byte what a
            # client without an identity sends.
            @test outbound == expected.outbound
        end

        @testset "absent when the config has no identity" begin
            expected, outbound, chain, _ = run_client(_TLS13_TEST_NO_IDENTITY_CONFIG, certificate_request_with())
            @test isempty(chain)
            @test outbound == expected.outbound
        end
    end

    @testset "HelloRetryRequest drops PSK binders when the selected suite hash changes" begin
        client_hello = _tls13_psk_client_hello(
            cipher_suite = TLHC._TLS13_AES_256_GCM_SHA384_ID,
            binder_len = 48,
        )
        client_hello.cipher_suites = UInt16[
            TLHC._TLS13_AES_256_GCM_SHA384_ID,
            TLHC._TLS13_AES_128_GCM_SHA256_ID,
        ]
        client_hello.supported_curves = UInt16[TLHC._TLS_GROUP_X25519, TLHC._TLS_GROUP_SECP256R1]
        key_share_provider = _tls13_openssl_key_share_provider(include_p256 = true)
        state = _tls13_psk_handshake_state(
            client_hello,
            collect(UInt8(0x41):UInt8(0x70));
            key_share_provider = key_share_provider,
        )

        expected_provider = _tls13_openssl_key_share_provider(include_p256 = true)
        expected_hello = _tls13_psk_client_hello(
            cipher_suite = TLHC._TLS13_AES_256_GCM_SHA384_ID,
            binder_len = 48,
        )
        expected_hello.cipher_suites = UInt16[
            TLHC._TLS13_AES_256_GCM_SHA384_ID,
            TLHC._TLS13_AES_128_GCM_SHA256_ID,
        ]
        expected_hello.supported_curves = UInt16[TLHC._TLS_GROUP_X25519, TLHC._TLS_GROUP_SECP256R1]
        TLHC._tls13_prepare_initial_client_hello!(expected_provider, expected_hello)
        hrr = _tls13_hello_retry_request(expected_hello.session_id, TLHC._TLS_GROUP_SECP256R1, UInt8[0xa1, 0xa2])
        TLHC._tls13_process_hello_retry_request!(expected_provider, expected_hello, hrr)
        retry_client_share = expected_hello.key_shares[1]::TLHC._TLSKeyShare
        retry_server_share = _tls13_server_share_and_secret(retry_client_share)
        retry_server_hello = _tls13_certificate_server_hello(
            expected_hello.session_id,
            retry_server_share.group,
            copy(retry_server_share.share_data),
        )
        io = _HandshakeMessageFlightIO([
            TLHC._marshal_handshake_message(retry_server_hello),
        ])

        TLHC._write_client_hello!(state, io)
        state.server_hello = _tls13_hello_retry_request(client_hello.session_id, TLHC._TLS_GROUP_SECP256R1, UInt8[0xa1, 0xa2])
        state.server_hello_raw = TLHC._marshal_handshake_message(state.server_hello)
        state.have_server_hello = true
        TLHC._check_server_hello_or_hrr!(state)
        TLHC._process_hello_retry_request!(state, io)

        retried_hello = TLHC._unmarshal_client_hello(io.outbound[2])::TLHC._ClientHelloMsg
        @test !state.has_psk
        @test state.did_hello_retry_request
        @test retried_hello.psk_identities == TLHC._TLSPSKIdentity[]
        @test retried_hello.psk_binders == Vector{UInt8}[]
        @test state.cipher_suite == TLHC._TLS13_AES_128_GCM_SHA256_ID
    end

    @testset "downgrade sentinels in TLS 1.3 ServerHello are rejected" begin
        key_share_provider = _tls13_openssl_key_share_provider()
        client_hello = _tls13_cert_client_hello()
        state = TLHC._TLS13ClientHandshakeState(
            client_hello,
            TLHC._TLS13_AES_128_GCM_SHA256_ID,
            key_share_provider,
            _tls13_certificate_verifier(),
        )
        client_share = state.client_hello.key_shares[1]::TLHC._TLSKeyShare
        server_share = _tls13_server_share_and_secret(client_share)
        server_hello = _tls13_certificate_server_hello(
            client_hello.session_id,
            server_share.group,
            copy(server_share.share_data),
        )
        copyto!(server_hello.random, 25, TLHC._TLS13_DOWNGRADE_CANARY_TLS12, 1, 8)
        state.server_hello = server_hello
        state.have_server_hello = true
        err = try
            TLHC._check_server_hello_or_hrr!(state)
            nothing
        catch ex
            ex
        end
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_ILLEGAL_PARAMETER
        end
    end

    @testset "ServerHello and HRR validation preserves Go alert semantics" begin
        capture_alert(f) = try
            f()
            nothing
        catch ex
            ex
        end

        function validation_state()
            hello = _tls13_cert_client_hello()
            provider = _tls13_openssl_key_share_provider()
            state = TLHC._TLS13ClientHandshakeState(
                hello,
                TLHC._TLS13_AES_128_GCM_SHA256_ID,
                provider,
                _tls13_certificate_verifier(),
            )
            client_share = state.client_hello.key_shares[1]::TLHC._TLSKeyShare
            server_share = _tls13_server_share_and_secret(client_share)
            state.server_hello = _tls13_certificate_server_hello(
                hello.session_id,
                server_share.group,
                copy(server_share.share_data),
            )
            state.have_server_hello = true
            return state
        end

        shared_cases = (
            ("missing supported_versions", TLHC._TLS_ALERT_MISSING_EXTENSION,
             sh -> (sh.supported_version = UInt16(0))),
            ("invalid supported_versions", TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
             sh -> (sh.supported_version = TLHC.TLS1_2_VERSION)),
            ("incorrect legacy version", TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
             sh -> (sh.vers = UInt16(0x0302))),
            ("forbidden legacy extension", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             sh -> (sh.ocsp_stapling = true)),
            ("nonzero legacy compression", TLHC._TLS_ALERT_DECODE_ERROR,
             sh -> (sh.compression_method = UInt8(1))),
        )
        for (label, expected_alert, mutate!) in shared_cases
            @testset "$label" begin
                state = validation_state()
                try
                    mutate!(state.server_hello)
                    err = capture_alert() do
                        TLHC._check_server_hello_or_hrr!(state)
                    end
                    @test err isa TLHC._TLSAlertError
                    err isa TLHC._TLSAlertError && @test err.alert == expected_alert
                finally
                    TLHC._securezero_tls13_client_handshake_state!(state)
                end
            end
        end

        normal_server_hello_cases = (
            ("cookie", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             sh -> (sh.cookie = UInt8[0x01])),
            ("HRR-form key share", TLHC._TLS_ALERT_DECODE_ERROR,
             sh -> (sh.selected_group = TLHC._TLS_GROUP_SECP256R1)),
            ("unsolicited ECH", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             sh -> (sh.encrypted_client_hello = UInt8[0x01])),
            ("invalid X25519 key share", TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
             sh -> (sh.server_share = TLHC._TLSKeyShare(TLHC._TLS_GROUP_X25519, zeros(UInt8, 31)))),
        )
        for (label, expected_alert, mutate!) in normal_server_hello_cases
            @testset "normal ServerHello $label" begin
                state = validation_state()
                try
                    mutate!(state.server_hello)
                    err = capture_alert() do
                        TLHC._check_server_hello_or_hrr!(state)
                        TLHC._process_server_hello!(state)
                    end
                    @test err isa TLHC._TLSAlertError
                    err isa TLHC._TLSAlertError && @test err.alert == expected_alert
                finally
                    TLHC._securezero_tls13_client_handshake_state!(state)
                end
            end
        end

        hrr_cases = (
            ("malformed ServerHello-form key share", TLHC._TLS_ALERT_DECODE_ERROR,
             sh -> begin
                 sh.selected_group = UInt16(0)
                 sh.cookie = UInt8[0x01]
                 sh.server_share = TLHC._TLSKeyShare(TLHC._TLS_GROUP_X25519, zeros(UInt8, 32))
            end),
            ("unsupported selected group", TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
             sh -> (sh.selected_group = TLHC._TLS_GROUP_SECP384R1)),
            ("redundant selected group", TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
             sh -> (sh.selected_group = TLHC._TLS_GROUP_X25519)),
            ("unsolicited ECH", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             sh -> (sh.encrypted_client_hello = UInt8[0x01])),
        )
        for (label, expected_alert, mutate!) in hrr_cases
            @testset "HRR $label" begin
                state = validation_state()
                try
                    state.server_hello = _tls13_hello_retry_request(
                        state.client_hello.session_id,
                        TLHC._TLS_GROUP_SECP256R1,
                        UInt8[0xa1],
                    )
                    mutate!(state.server_hello)
                    err = capture_alert() do
                        TLHC._check_server_hello_or_hrr!(state)
                        TLHC._process_hello_retry_request!(state, _HandshakeMessageFlightIO())
                    end
                    @test err isa TLHC._TLSAlertError
                    err isa TLHC._TLSAlertError && @test err.alert == expected_alert
                finally
                    TLHC._securezero_tls13_client_handshake_state!(state)
                end
            end
        end
    end

    @testset "EncryptedExtensions validation preserves Go alert semantics" begin
        capture_alert(f) = try
            f()
            nothing
        catch ex
            ex
        end

        parameter_cases = (
            ("unrequested ALPN", TLHC._TLS_ALERT_NO_APPLICATION_PROTOCOL,
             hello -> empty!(hello.alpn_protocols),
             msg -> (msg.alpn_protocol = "h2")),
            ("incompatible ALPN", TLHC._TLS_ALERT_NO_APPLICATION_PROTOCOL,
             _hello -> nothing,
             msg -> (msg.alpn_protocol = "http/1.1")),
            ("unexpected QUIC parameters", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             _hello -> nothing,
             msg -> (msg.quic_transport_parameters = UInt8[])),
            ("missing QUIC parameters", TLHC._TLS_ALERT_MISSING_EXTENSION,
             hello -> (hello.quic_transport_parameters = UInt8[]),
             _msg -> nothing),
            ("unsolicited early data", TLHC._TLS_ALERT_UNSUPPORTED_EXTENSION,
             _hello -> nothing,
             msg -> (msg.early_data = true)),
        )
        for (label, expected_alert, mutate_hello!, mutate_msg!) in parameter_cases
            @testset "$label" begin
                hello = _tls13_cert_client_hello()
                mutate_hello!(hello)
                state = TLHC._TLS13ClientHandshakeState(
                    hello,
                    TLHC._TLS13_AES_128_GCM_SHA256_ID,
                    _tls13_openssl_key_share_provider(),
                    _tls13_certificate_verifier(),
                )
                try
                    state.transcript = TLHC._TranscriptHash(TLHC._HASH_SHA256)
                    msg = TLHC._EncryptedExtensionsMsg()
                    mutate_msg!(msg)
                    io = _HandshakeMessageFlightIO([TLHC._marshal_handshake_message(msg)])
                    err = capture_alert() do
                        TLHC._read_server_parameters!(state, io)
                    end
                    @test err isa TLHC._TLSAlertError
                    err isa TLHC._TLSAlertError && @test err.alert == expected_alert
                finally
                    TLHC._securezero_tls13_client_handshake_state!(state)
                end
            end
        end
    end

    @testset "certificate verify mismatches are rejected before client finished" begin
        key_share_provider = _tls13_openssl_key_share_provider()
        expected = _compute_tls13_real_certificate_server_flight(_tls13_cert_client_hello())
        bad_certificate_verify = copy(expected.inbound[4])
        bad_certificate_verify[end] = xor(bad_certificate_verify[end], 0xff)
        inbound = copy(expected.inbound)
        inbound[4] = bad_certificate_verify

        state = TLHC._TLS13ClientHandshakeState(_tls13_cert_client_hello(), TLHC._TLS13_AES_128_GCM_SHA256_ID, key_share_provider, _tls13_certificate_verifier())
        io = _HandshakeMessageFlightIO(inbound)

        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_DECRYPT_ERROR
        end
        @test length(io.outbound) == 1
        @test !state.complete
    end

    @testset "unsupported certificate verify algorithms are rejected" begin
        key_share_provider = _tls13_openssl_key_share_provider()
        expected = _compute_tls13_real_certificate_server_flight(_tls13_cert_client_hello())
        bad_certificate_verify = TLHC._CertificateVerifyMsg(
            TLHC._TLS_SIGNATURE_RSA_PSS_RSAE_SHA384,
            copy(expected.certificate_verify.signature),
        )
        inbound = copy(expected.inbound)
        inbound[4] = TLHC._marshal_handshake_message(bad_certificate_verify)

        state = TLHC._TLS13ClientHandshakeState(_tls13_cert_client_hello(), TLHC._TLS13_AES_128_GCM_SHA256_ID, key_share_provider, _tls13_certificate_verifier())
        io = _HandshakeMessageFlightIO(inbound)

        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_ILLEGAL_PARAMETER
        end
        @test length(io.outbound) == 1
        @test !state.complete
    end

    @testset "certificate verify algorithms must match the certificate key" begin
        expected_hello = _tls13_cert_client_hello()
        push!(expected_hello.supported_signature_algorithms, TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256)
        expected = _compute_tls13_real_certificate_server_flight(expected_hello)
        incompatible_verify = TLHC._CertificateVerifyMsg(
            TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
            copy(expected.certificate_verify.signature),
        )
        inbound = copy(expected.inbound)
        inbound[4] = TLHC._marshal_handshake_message(incompatible_verify)

        state_hello = _tls13_cert_client_hello()
        push!(state_hello.supported_signature_algorithms, TLHC._TLS_SIGNATURE_ECDSA_SECP256R1_SHA256)
        state = TLHC._TLS13ClientHandshakeState(
            state_hello,
            TLHC._TLS13_AES_128_GCM_SHA256_ID,
            _tls13_openssl_key_share_provider(),
            _tls13_certificate_verifier(),
        )
        io = _HandshakeMessageFlightIO(inbound)
        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        # Go surfaces a scheme-vs-key mismatch through verifyHandshakeSignature
        # as decrypt_error, not as an illegal_parameter pre-check.
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_DECRYPT_ERROR
            @test occursin("invalid signature by the server certificate", err.message)
        end
        @test length(io.outbound) == 1
        @test !state.complete
    end

    @testset "certificate verify rejects PKCS#1 v1.5 schemes with illegal_parameter" begin
        expected_hello = _tls13_cert_client_hello()
        push!(expected_hello.supported_signature_algorithms, TLHC._TLS_SIGNATURE_RSA_PKCS1_SHA256)
        expected = _compute_tls13_real_certificate_server_flight(expected_hello)
        pkcs1_verify = TLHC._CertificateVerifyMsg(
            TLHC._TLS_SIGNATURE_RSA_PKCS1_SHA256,
            copy(expected.certificate_verify.signature),
        )
        inbound = copy(expected.inbound)
        inbound[4] = TLHC._marshal_handshake_message(pkcs1_verify)

        state_hello = _tls13_cert_client_hello()
        push!(state_hello.supported_signature_algorithms, TLHC._TLS_SIGNATURE_RSA_PKCS1_SHA256)
        state = TLHC._TLS13ClientHandshakeState(
            state_hello,
            TLHC._TLS13_AES_128_GCM_SHA256_ID,
            _tls13_openssl_key_share_provider(),
            _tls13_certificate_verifier(),
        )
        io = _HandshakeMessageFlightIO(inbound)
        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        # RFC 8446 section 4.4.3: PKCS#1 v1.5 is invalid for a TLS 1.3
        # CertificateVerify even when the scheme was offered for TLS 1.2.
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_ILLEGAL_PARAMETER
            @test occursin("certificate used with invalid signature algorithm", err.message)
        end
        @test length(io.outbound) == 1
        @test !state.complete
    end

    @testset "empty certificate chains are rejected before certificate verification" begin
        key_share_provider = _tls13_openssl_key_share_provider()
        expected = _compute_tls13_real_certificate_server_flight(_tls13_cert_client_hello())
        inbound = copy(expected.inbound)
        inbound[3] = TLHC._marshal_handshake_message(TLHC._CertificateMsgTLS13())

        state = TLHC._TLS13ClientHandshakeState(_tls13_cert_client_hello(), TLHC._TLS13_AES_128_GCM_SHA256_ID, key_share_provider, _tls13_certificate_verifier())
        io = _HandshakeMessageFlightIO(inbound)

        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_DECODE_ERROR
        end
        @test length(io.outbound) == 1
        @test !state.complete
    end

    @testset "server finished mismatches are rejected before client finished" begin
        psk = UInt8[0x41, 0x42, 0x43, 0x44, 0x45, 0x46]
        expected = _compute_tls13_psk_server_flight(_tls13_psk_client_hello(), psk)
        bad_finished = copy(expected.inbound[3])
        bad_finished[end] = xor(bad_finished[end], 0xff)
        io = _HandshakeMessageFlightIO([expected.inbound[1], expected.inbound[2], bad_finished])
        state = _tls13_psk_handshake_state(_tls13_psk_client_hello(), psk)

        err = try
            TLHC._client_handshake_tls13!(state, io, _TLS13_TEST_NO_IDENTITY_CONFIG)
            nothing
        catch ex
            ex
        end
        @test err isa TLHC._TLSAlertError
        if err isa TLHC._TLSAlertError
            @test err.alert == TLHC._TLS_ALERT_DECRYPT_ERROR
        end
        @test length(io.outbound) == 1
    end

    @testset "post-handshake tickets preserve parse and validation alerts" begin
        function ticket_raw(; lifetime = UInt32(60), label = UInt8[0xa0])
            ticket = TLHC._NewSessionTicketMsgTLS13()
            ticket.lifetime = lifetime
            ticket.age_add = 0x05060708
            ticket.nonce = UInt8[0x90, 0x91]
            ticket.label = copy(label)
            return TLHC._marshal_handshake_message(ticket)
        end

        cases = (
            (
                "invalid lifetime",
                ticket_raw(lifetime = TLHC._TLS13_MAX_SESSION_TICKET_LIFETIME + UInt32(1)),
                TLHC._TLS_ALERT_ILLEGAL_PARAMETER,
            ),
            ("empty ticket label", ticket_raw(label = UInt8[]), TLHC._TLS_ALERT_DECODE_ERROR),
            (
                "malformed ticket",
                UInt8[TLHC._HANDSHAKE_TYPE_NEW_SESSION_TICKET, 0x00, 0x00, 0x01, 0x00],
                TLHC._TLS_ALERT_DECODE_ERROR,
            ),
            (
                "valid wrong message type",
                TLHC._marshal_handshake_message(TLHC._FinishedMsg(UInt8[0x01])),
                TLHC._TLS_ALERT_UNEXPECTED_MESSAGE,
            ),
        )
        for (label, raw, expected_alert) in cases
            @testset "$label" begin
                state = _tls13_psk_handshake_state(
                    _tls13_psk_client_hello(),
                    UInt8[0x41, 0x42, 0x43],
                )
                try
                    err = try
                        TLHC._read_post_handshake_messages!(state, _HandshakeMessageFlightIO([raw]))
                        nothing
                    catch ex
                        ex
                    end
                    @test err isa TLHC._TLSAlertError
                    err isa TLHC._TLSAlertError && @test err.alert == expected_alert
                finally
                    TLHC._securezero_tls13_client_handshake_state!(state)
                end
            end
        end
    end
end
