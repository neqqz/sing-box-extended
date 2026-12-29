# TrustTunnel

Replace the hostname, credentials and certificate paths in the two JSON files.
The client listens on `127.0.0.1:7897` for HTTP and SOCKS requests.
The certificate must cover the hostname in `server`.

The client uses HTTP/2 by default. To use HTTP/3, add `"quic": true` to the
TrustTunnel outbound. The server example accepts both transports on port 443.
Both carry TCP and UDP traffic. The server does not implement ICMP.

One transport session handles multiple streams by default. To spread streams
over several sessions, enable `multiplex`. With both limits configured,
`max_streams` is the threshold for opening another session and `max_connections`
caps the pool. At the cap, new streams use the least busy session.
