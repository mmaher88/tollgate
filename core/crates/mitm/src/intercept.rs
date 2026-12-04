//! Terminating TLS for an intercepted connection and serving its HTTP requests.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OwnedSemaphorePermit;
use tokio_rustls::TlsAcceptor;
use tollgate_common::clock::{Reading, unix_secs};
use tollgate_common::stats::Stats;
use tollgate_policy::RejectionKind;

use crate::count::Counted;
use crate::flight::FlightWatch;
use crate::http::{authority, bare_host};
use crate::idle::{self, Activity};
use crate::proxy::State;
use crate::request;
use crate::upstream::Target;

/// The site an intercepted connection talks to.
pub(crate) struct Origin {
    /// The SNI, or the `CONNECT` host when the client sent none. Used for the leaf, the
    /// URL, the upstream TLS name and pin learning.
    pub(crate) name: String,
    /// The `CONNECT` host, which is dialed.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    pub(crate) fn authority(&self) -> String {
        authority(&self.name, self.port, 443)
    }

    pub(crate) fn target(&self) -> Target {
        Target {
            tls: true,
            host: self.host.clone(),
            port: self.port,
            server_name: self.name.clone(),
        }
    }

    /// True when an HTTP/2 `:authority` names this origin.
    pub(crate) fn matches(&self, authority: &hyper::http::uri::Authority) -> bool {
        bare_host(authority.host()).eq_ignore_ascii_case(&self.name)
            && authority.port_u16().unwrap_or(443) == self.port
    }
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The ALPN protocols of a client connection the proxy serves HTTP on.
pub(crate) const HTTP_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// The TLS configuration for a client connection the proxy terminates, intercepted or
/// blocked (see `crate::sink`): `leaf`, the ALPN protocols `alpn` ([`HTTP_ALPN`], or none,
/// which ignores the client's ALPN and negotiates none), and the shared session cache. The
/// leaf is issued before the handshake, so a certificate problem can never look like a
/// client rejecting us.
pub(crate) fn server_config(
    state: &State,
    leaf: Arc<CertifiedKey>,
    alpn: &[&[u8]],
) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(state.provider.clone())
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCert(leaf)));
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.session_storage = state.sessions.clone();
    Arc::new(config)
}

/// Holds `permit` until the client connection ends. `received` is when the client's
/// `CONNECT` reached the proxy, from which the age of a refused handshake is counted, on a
/// clock that keeps counting while the device sleeps.
pub(crate) async fn intercept<C>(
    state: Arc<State>,
    client: C,
    origin: Origin,
    leaf: Arc<CertifiedKey>,
    permit: OwnedSemaphorePermit,
    received: Reading,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _permit = permit;
    Stats::inc(&state.ctx.stats.connections_intercepted);
    let acceptor = TlsAcceptor::from(server_config(&state, leaf, HTTP_ALPN));
    let stats = state.ctx.stats.clone();
    let client = Counted::new(client, stats, |stats| &stats.bytes_intercepted);
    let accept = acceptor.accept(FlightWatch::new(client)).into_fallible();
    let timeout = state.options.handshake_timeout;
    let handshake = tokio::time::timeout(timeout, accept).await;
    let tls = match handshake {
        Err(_) => {
            let name = &origin.name;
            let message = format!("TLS handshake for {name} timed out after {timeout:?}");
            return state.log_client("timeout", name, &message);
        }
        Ok(Err((e, client))) => {
            return report_handshake_failure(&state, &origin.name, &e, &client, received);
        }
        Ok(Ok(tls)) => tls,
    };
    let trusted = Reading::now();
    state
        .ctx
        .policy
        .record_intercepted_handshake(&origin.name, unix_secs());

    let activity = Activity::new();
    state.add_intercepted(&activity);
    let requests = Arc::new(AtomicU64::new(0));
    let origin = Arc::new(origin);
    let service = {
        let state = state.clone();
        let origin = origin.clone();
        let activity = activity.clone();
        let requests = requests.clone();
        service_fn(move |req| {
            requests.fetch_add(1, Ordering::Relaxed);
            request::handle(state.clone(), origin.clone(), activity.start(), req)
        })
    };
    let conn = state
        .server
        .serve_connection_with_upgrades(TokioIo::new(tls), service);
    let (result, closed_idle) = idle::serve(conn, &activity, state.options.idle_timeout, |conn| {
        conn.graceful_shutdown()
    })
    .await;
    if requests.load(Ordering::Relaxed) == 0 && !closed_idle {
        // A statistic and a line in the log only, until a device log shows an app failing
        // this way: a client that trusts us, opens a connection ahead and never uses it
        // looks the same, and so the handshake counted as trust above.
        Stats::inc(&state.ctx.stats.tls_abandoned_after_handshake);
        let name = &origin.name;
        let after_ms = Reading::now().total_ms.saturating_sub(trusted.total_ms);
        let message = format!(
            "{name} completed the handshake with our certificate and closed {after_ms} ms \
             later without a request"
        );
        state.log_client("no request", name, &message);
    }
    match result {
        Some(Err(e)) => log::debug!("intercepted connection to {}: {e}", origin.name),
        Some(Ok(())) => {}
        None => log::debug!(
            "intercepted connection to {}: the client did not close in time, dropped",
            origin.name
        ),
    }
}

/// Two kinds of handshake failure feed pin learning: an alert that rejects our certificate,
/// and a client that hangs up without one after our certificate reached it (a silent
/// refusal, see `crate::flight`), which the policy learns from under its own rules, by how
/// long after `received` (the client's `CONNECT`) it came. Anything else (no shared cipher
/// suite, a client that hangs up before our certificate reached it, garbage) is our
/// problem or noise, and is only logged: with the host, since a client that cannot
/// complete a handshake with the proxy at all fails on that host every time and teaches
/// nothing (see [`State::log_client`]).
fn report_handshake_failure<C>(
    state: &State,
    name: &str,
    error: &io::Error,
    client: &FlightWatch<C>,
    received: Reading,
) {
    let Some(kind) = rejection_kind(error) else {
        if !hung_up(error) {
            let message = format!("TLS handshake for {name} failed: {error}");
            return state.log_client("handshake", name, &message);
        }
        if client.certificate_delivered() {
            return report_silent_refusal(state, name, error, received);
        }
        let age_ms = Reading::now().total_ms.saturating_sub(received.total_ms);
        let message = format!(
            "{name} hung up during the handshake before our certificate reached it, {age_ms} \
             ms after connecting: {error}"
        );
        return state.log_client("early", name, &message);
    };
    Stats::inc(&state.ctx.stats.tls_client_rejections);
    if state
        .ctx
        .policy
        .record_client_rejection(name, kind, unix_secs())
    {
        log::info!("{name} rejects our certificate; passing it through from now on");
    } else {
        let message = format!(
            "{name} rejected our certificate with an alert ({kind:?}), which alone does not \
             pass it through"
        );
        state.log_client("alert", name, &message);
    }
}

fn rejection_kind(error: &io::Error) -> Option<RejectionKind> {
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(AlertDescription::UnknownCA) => Some(RejectionKind::UnknownCa),
        rustls::Error::AlertReceived(AlertDescription::BadCertificate) => {
            Some(RejectionKind::BadCertificate)
        }
        rustls::Error::AlertReceived(AlertDescription::CertificateUnknown) => {
            Some(RejectionKind::CertificateUnknown)
        }
        rustls::Error::AlertReceived(AlertDescription::DecryptError) => {
            Some(RejectionKind::DecryptError)
        }
        _ => None,
    }
}

/// A client hung up during the handshake for `name` after our certificate reached it,
/// with `error`: counted, and taught to the policy with how long after `received` it was.
/// Time the device slept counts: a client suspended in its handshake, which hangs up when
/// the device wakes, did not hang up at once. The policy decides whether the host is
/// passed through, and says so in the log.
fn report_silent_refusal(state: &State, name: &str, error: &io::Error, received: Reading) {
    Stats::inc(&state.ctx.stats.tls_silent_refusals);
    let age_ms = Reading::now().total_ms.saturating_sub(received.total_ms);
    let policy = &state.ctx.policy;
    if !policy.record_silent_refusal(name, age_ms, unix_secs()) {
        log::debug!(
            "{name} hung up during the handshake after our certificate, {age_ms} ms after its \
             CONNECT: {error}"
        );
    }
}

/// Whether a failed handshake is the client hanging up without saying why: the connection
/// ended (end of stream or a reset), or the client sent close_notify, which rustls reports
/// as a received alert during a TLS 1.3 handshake (TLS 1.2 ignores it and then sees the end
/// of stream), or user_canceled at the fatal level (at the warning level it is ignored).
fn hung_up(error: &io::Error) -> bool {
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted => true,
        _ => matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(
                AlertDescription::CloseNotify | AlertDescription::UserCanceled
            ))
        ),
    }
}
