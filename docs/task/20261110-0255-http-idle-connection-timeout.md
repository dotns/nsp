# 20261110-0255-http-idle-connection-timeout Close idle connections on the plain HTTP listeners

- **status**: completed
- **priority**: P0
- **owner**: main/2026-11-10
- **createdAt**: 2026-11-10 02:55

## Description

The newv push listener (`newv.listen`), the newv metrics listener
(`newv.metrics_listen`) and the Outline metrics listener
(`shadowsocks.metrics_listen`) run on `axum::serve`, which sets no
timer: a connection that never sends a request is kept forever. On the
newv fleet the push port is published to the internet and gets about
10k such connections a day per port (one source address held 5,751);
an nsp process reached 288k open sockets, and on 43.239.85.4 the
system file table filled up (ENFILE): DB opens, peer installs, docker
exec and ssh sessions all failed.

These listeners serve HTTP/1.1 only. Serve them with hyper's HTTP/1
connection builder and a timer, so a connection that has not sent a
complete request head within the header read timeout, before its first
request or between keep-alive requests, is closed.

Acceptance: a test connection that sends nothing, and one that goes
silent after a response, are both closed by the server after the
timeout; requests still get their responses and the handlers still see
the peer address (`allow_from`).

## ActiveForm

Closing idle connections on the plain HTTP listeners

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: New plain_http::serve (hyper http1 + TokioTimer, 30 s header read timeout, ConnectInfo inserted per connection) serves newv push/metrics and Outline metrics. Tests a_connection_that_sends_nothing_is_closed and a_connection_idle_after_a_response_is_closed failed on axum::serve (open after 3 s) and pass now; nsp suite, clippy -D warnings and fmt pass. The admin listener (axum_server, auto HTTP/1+2) is not covered; tracked in tk.
