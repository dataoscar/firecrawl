//! A loopback SOCKS5 proxy that the local Chrome is forced through.
//!
//! The plain fetcher resolves and checks every address itself. A browser does
//! its own networking, so checking only the URL we navigate to would miss
//! redirects, subresources, scripts' own requests and WebSockets. Routing
//! Chrome through this proxy puts every connection it makes through the same
//! network policy, applied to the address that is actually dialled.
//!
//! With an upstream HTTP proxy configured, the guard dials that proxy instead
//! of the target and asks it to `CONNECT`. Names are then not resolved here at
//! all: the proxy does the lookup, so no DNS query leaves this machine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::guard::{self, NetworkPolicy};

const REPLY_OK: u8 = 0;
const REPLY_FAILURE: u8 = 1;
const REPLY_NOT_ALLOWED: u8 = 2;
const REPLY_HOST_UNREACHABLE: u8 = 4;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 7;
const REPLY_ADDRESS_NOT_SUPPORTED: u8 = 8;

/// An HTTP proxy that every connection leaves through.
#[derive(Debug, PartialEq, Eq)]
pub struct UpstreamProxy {
  host: String,
  port: u16,
  /// The `Proxy-Authorization` header value, when the URL carries credentials.
  auth: Option<String>,
}

impl UpstreamProxy {
  /// Parse `http://[user:password@]host[:port]`.
  pub fn parse(raw: &str) -> Result<Self, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("--proxy is not a valid URL: {e}"))?;
    if url.scheme() != "http" {
      return Err(format!(
        "--proxy must be an http:// proxy, got '{}://'",
        url.scheme()
      ));
    }
    let host = match url.host() {
      Some(url::Host::Domain(d)) => d.to_string(),
      Some(url::Host::Ipv4(ip)) => ip.to_string(),
      Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
      None => return Err("--proxy needs a host, like http://127.0.0.1:8080".to_string()),
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let auth = if url.username().is_empty() && url.password().is_none() {
      None
    } else {
      let credentials = format!(
        "{}:{}",
        percent_decode(url.username()),
        percent_decode(url.password().unwrap_or(""))
      );
      Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
      ))
    };
    Ok(Self { host, port, auth })
  }

  /// Open a tunnel to `authority` (`host:port`) through the proxy.
  async fn tunnel(&self, authority: &str) -> std::io::Result<TcpStream> {
    let fail = |m: &str| std::io::Error::other(m.to_string());
    let mut stream = tokio::time::timeout(
      Duration::from_secs(15),
      TcpStream::connect((self.host.trim_matches(['[', ']']), self.port)),
    )
    .await
    .map_err(|_| fail("the proxy did not answer in time"))??;
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = &self.auth {
      request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    // Read the response head a byte at a time so nothing of the tunnel itself
    // is consumed.
    let mut head = Vec::with_capacity(128);
    let read = async {
      let mut byte = [0u8; 1];
      while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8192 {
          return Err(fail("the proxy's response was too long"));
        }
        if stream.read(&mut byte).await? == 0 {
          return Err(fail("the proxy closed the connection"));
        }
        head.push(byte[0]);
      }
      Ok(())
    };
    tokio::time::timeout(Duration::from_secs(15), read)
      .await
      .map_err(|_| fail("the proxy did not answer in time"))??;
    let line = String::from_utf8_lossy(&head);
    let status = line
      .lines()
      .next()
      .and_then(|l| l.split_whitespace().nth(1))
      .and_then(|c| c.parse::<u16>().ok());
    match status {
      Some(200..=299) => Ok(stream),
      other => Err(fail(&format!(
        "the proxy refused the connection ({})",
        other.map_or("no status".to_string(), |c| c.to_string())
      ))),
    }
  }
}

fn percent_decode(s: &str) -> String {
  let bytes = s.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let Some(v) = s
        .get(i + 1..i + 3)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
      {
        out.push(v);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

pub struct GuardProxy {
  addr: SocketAddr,
  task: tokio::task::JoinHandle<()>,
}

impl GuardProxy {
  /// Listen on a free loopback port and start serving.
  pub async fn start(
    policy: NetworkPolicy,
    upstream: Option<Arc<UpstreamProxy>>,
  ) -> std::io::Result<Self> {
    Self::start_now(policy, upstream)
  }

  /// The same, for callers that are not async. Must run inside a Tokio runtime.
  pub fn start_now(
    policy: NetworkPolicy,
    upstream: Option<Arc<UpstreamProxy>>,
  ) -> std::io::Result<Self> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let task = tokio::spawn(async move {
      loop {
        // A failed accept (too many open files, say) is not a reason to
        // stop: Chrome would lose its only way out for the rest of the run.
        let Ok((client, _)) = listener.accept().await else {
          tokio::time::sleep(Duration::from_millis(50)).await;
          continue;
        };
        let upstream = upstream.clone();
        tokio::spawn(async move {
          let _ = serve(client, policy, upstream).await;
        });
      }
    });
    Ok(Self { addr, task })
  }

  pub fn addr(&self) -> SocketAddr {
    self.addr
  }

  /// The Chrome switches that send every connection through this proxy:
  /// loopback included, no QUIC or other UDP path around it, and no DNS
  /// lookups of its own.
  pub fn chrome_args(&self) -> Vec<String> {
    vec![
      format!("proxy-server=socks5://{}", self.addr),
      "proxy-bypass-list=<-loopback>".to_string(),
      "disable-quic".to_string(),
      "force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
      format!(
        "host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}",
        self.addr.ip()
      ),
    ]
  }
}

impl Drop for GuardProxy {
  fn drop(&mut self) {
    self.task.abort();
  }
}

async fn reply(client: &mut TcpStream, code: u8) -> std::io::Result<()> {
  client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Why a target is refused: the SOCKS reply code and, when the network
/// policy is the cause, the guard's own explanation.
struct Refused {
  code: u8,
  reason: Option<String>,
}

impl Refused {
  fn policy(reason: String) -> Self {
    Self {
      code: REPLY_NOT_ALLOWED,
      reason: Some(reason),
    }
  }
}

/// Where an allowed SOCKS request goes.
enum Destination {
  /// Dial these addresses ourselves.
  Direct(Vec<SocketAddr>),
  /// Ask the upstream proxy for `host:port`, and let it resolve the name.
  Tunnel(String),
}

/// Where a SOCKS request may connect, or why it is refused. With
/// `remote_dns` (an upstream proxy is set) a name is checked as a name and
/// never looked up here.
async fn allowed_targets(
  host: Target,
  port: u16,
  policy: NetworkPolicy,
  remote_dns: bool,
) -> Result<Destination, Refused> {
  match host {
    Target::Ip(ip) => {
      guard::check_ip(ip, policy).map_err(|e| Refused::policy(e.0))?;
      if remote_dns {
        let authority = match ip {
          IpAddr::V4(v4) => format!("{v4}:{port}"),
          IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        };
        return Ok(Destination::Tunnel(authority));
      }
      Ok(Destination::Direct(vec![SocketAddr::new(ip, port)]))
    }
    Target::Name(name) => {
      // Names the guard treats as local ("localhost", "*.internal") are
      // refused before any lookup, the same as for a URL.
      let as_url = Url::parse(&format!("http://{name}:{port}/")).map_err(|_| {
        Refused::policy(format!("'{name}' is not a host Firecrawl Local may reach"))
      })?;
      guard::check_url(&as_url, policy).map_err(|e| Refused::policy(e.0))?;
      if remote_dns {
        // The host as parsed, so what was checked is what is sent.
        let host = as_url.host_str().unwrap_or_default();
        return Ok(Destination::Tunnel(format!("{host}:{port}")));
      }
      let resolved: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), port))
        .await
        .map_err(|_| Refused {
          code: REPLY_HOST_UNREACHABLE,
          reason: None,
        })?
        .collect();
      // The reason names the kind of address, never the address itself:
      // what an internal name resolves to is not the caller's to learn.
      let mut never_reachable = false;
      let mut allowed = Vec::new();
      let any = !resolved.is_empty();
      for addr in resolved {
        match guard::check_ip(addr.ip(), policy) {
          Ok(()) => allowed.push(addr),
          Err(_) => never_reachable |= guard::ip_always_blocked(addr.ip()),
        }
      }
      if allowed.is_empty() {
        return Err(Refused::policy(name_refusal(&name, any, never_reachable)));
      }
      Ok(Destination::Direct(allowed))
    }
  }
}

/// The reason a hostname is refused. It names the kind of address the name
/// resolved to and never the address.
fn name_refusal(name: &str, resolved_any: bool, never_reachable: bool) -> String {
  if !resolved_any {
    format!("'{name}' does not resolve to any address")
  } else if never_reachable {
    format!("'{name}' resolves to a link-local or metadata address, which is never reachable")
  } else {
    format!("'{name}' resolves to a private address; private targets are off")
  }
}

enum Target {
  Ip(IpAddr),
  Name(String),
}

/// Why the proxy would refuse a URL's host, if the network policy is the
/// cause. Chrome reports a refusal only as a failed proxy connection, so the
/// browser asks here to tell "this target is off limits" from an ordinary
/// connection failure.
pub async fn refusal_reason(url: &Url, policy: NetworkPolicy, remote_dns: bool) -> Option<String> {
  let host = url.host_str()?;
  let bare = host.trim_start_matches('[').trim_end_matches(']');
  let target = match bare.parse::<IpAddr>() {
    Ok(ip) => Target::Ip(ip),
    Err(_) => Target::Name(bare.to_string()),
  };
  allowed_targets(
    target,
    url.port_or_known_default().unwrap_or(80),
    policy,
    remote_dns,
  )
  .await
  .err()
  .and_then(|refused| refused.reason)
}

async fn serve(
  mut client: TcpStream,
  policy: NetworkPolicy,
  upstream: Option<Arc<UpstreamProxy>>,
) -> std::io::Result<()> {
  // Greeting: version, then the auth methods the client offers. No auth is
  // needed on a loopback listener only this process's Chrome is told about.
  let mut head = [0u8; 2];
  client.read_exact(&mut head).await?;
  if head[0] != 5 {
    return Ok(());
  }
  let mut methods = vec![0u8; head[1] as usize];
  client.read_exact(&mut methods).await?;
  client.write_all(&[5, 0]).await?;

  // Request: version, command, reserved, address type.
  let mut request = [0u8; 4];
  client.read_exact(&mut request).await?;
  if request[0] != 5 || request[1] != 1 {
    return reply(&mut client, REPLY_COMMAND_NOT_SUPPORTED).await;
  }
  let host = match request[3] {
    1 => {
      let mut raw = [0u8; 4];
      client.read_exact(&mut raw).await?;
      Target::Ip(IpAddr::V4(Ipv4Addr::from(raw)))
    }
    4 => {
      let mut raw = [0u8; 16];
      client.read_exact(&mut raw).await?;
      Target::Ip(IpAddr::V6(Ipv6Addr::from(raw)))
    }
    3 => {
      let mut len = [0u8; 1];
      client.read_exact(&mut len).await?;
      let mut raw = vec![0u8; len[0] as usize];
      client.read_exact(&mut raw).await?;
      let name = String::from_utf8_lossy(&raw).to_string();
      // Chrome sends IP literals as names when a page uses one.
      match name
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
      {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Name(name),
      }
    }
    _ => return reply(&mut client, REPLY_ADDRESS_NOT_SUPPORTED).await,
  };
  let mut port = [0u8; 2];
  client.read_exact(&mut port).await?;
  let port = u16::from_be_bytes(port);

  let destination = match allowed_targets(host, port, policy, upstream.is_some()).await {
    Ok(d) => d,
    Err(refused) => return reply(&mut client, refused.code).await,
  };
  let upstream_stream = match (destination, upstream) {
    (Destination::Tunnel(authority), Some(proxy)) => proxy.tunnel(&authority).await.ok(),
    (Destination::Direct(targets), _) => {
      let mut found = None;
      for target in targets {
        if let Ok(Ok(stream)) =
          tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(target)).await
        {
          found = Some(stream);
          break;
        }
      }
      found
    }
    (Destination::Tunnel(_), None) => None,
  };
  let Some(mut upstream) = upstream_stream else {
    return reply(&mut client, REPLY_FAILURE).await;
  };
  reply(&mut client, REPLY_OK).await?;
  let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Speak just enough SOCKS5 to ask the proxy for one connection, and
  /// return its reply code and the stream.
  async fn ask(proxy: SocketAddr, address: &[u8], port: u16) -> (u8, TcpStream) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await.unwrap();
    assert_eq!(chosen, [5, 0]);
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(address);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut answer = [0u8; 10];
    stream.read_exact(&mut answer).await.unwrap();
    (answer[1], stream)
  }

  fn name(host: &str) -> Vec<u8> {
    let mut v = vec![3, host.len() as u8];
    v.extend_from_slice(host.as_bytes());
    v
  }

  async fn echo_server() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
      while let Ok((mut s, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut buf = [0u8; 5];
          if s.read_exact(&mut buf).await.is_ok() {
            let _ = s.write_all(&buf).await;
          }
        });
      }
    });
    port
  }

  #[tokio::test]
  async fn public_only_refuses_loopback_private_and_local_names() {
    let port = echo_server().await;
    let proxy = GuardProxy::start(NetworkPolicy::PublicOnly, None)
      .await
      .unwrap();
    for address in [
      vec![1, 127, 0, 0, 1],
      vec![1, 10, 0, 0, 5],
      vec![1, 192, 168, 1, 1],
      vec![1, 169, 254, 169, 254],
      name("localhost"),
      name("127.0.0.1"),
      name("[::1]"),
      name("metadata.google.internal"),
    ] {
      let (code, _) = ask(proxy.addr(), &address, port).await;
      assert_eq!(code, REPLY_NOT_ALLOWED, "{address:?} should be refused");
    }
  }

  #[tokio::test]
  async fn allow_private_reaches_loopback_but_never_metadata() {
    let port = echo_server().await;
    let proxy = GuardProxy::start(NetworkPolicy::AllowPrivate, None)
      .await
      .unwrap();

    let (code, mut stream) = ask(proxy.addr(), &[1, 127, 0, 0, 1], port).await;
    assert_eq!(code, REPLY_OK);
    stream.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello");

    let (code, _) = ask(proxy.addr(), &[1, 169, 254, 169, 254], 80).await;
    assert_eq!(code, REPLY_NOT_ALLOWED);
  }

  #[tokio::test]
  async fn refusals_are_explained() {
    let local = Url::parse("http://127.0.0.1:8080/").unwrap();
    assert!(refusal_reason(&local, NetworkPolicy::PublicOnly, false)
      .await
      .is_some_and(|m| m.contains("private")));
    assert!(refusal_reason(&local, NetworkPolicy::AllowPrivate, false)
      .await
      .is_none());
    // With private targets on, the reason is the metadata rule, not
    // "private targets are off".
    let metadata = Url::parse("http://169.254.169.254/latest/").unwrap();
    let why = refusal_reason(&metadata, NetworkPolicy::AllowPrivate, false)
      .await
      .unwrap();
    assert!(
      why.contains("never reachable") && !why.contains("are off"),
      "{why}"
    );
  }

  #[test]
  fn a_named_refusal_does_not_reveal_the_address() {
    let private = name_refusal("intranet.example", true, false);
    assert!(
      private.contains("private") && private.contains("intranet.example"),
      "{private}"
    );
    let metadata = name_refusal("meta.example", true, true);
    assert!(metadata.contains("never reachable"), "{metadata}");
    for message in [
      private,
      metadata,
      name_refusal("gone.example", false, false),
    ] {
      assert!(!message.chars().any(|c| c.is_ascii_digit()), "{message}");
    }
  }

  #[tokio::test]
  async fn only_connect_is_supported() {
    let proxy = GuardProxy::start(NetworkPolicy::AllowPrivate, None)
      .await
      .unwrap();
    let mut stream = TcpStream::connect(proxy.addr()).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await.unwrap();
    // Command 3 is UDP associate.
    stream
      .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 53])
      .await
      .unwrap();
    let mut answer = [0u8; 10];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[1], REPLY_COMMAND_NOT_SUPPORTED);
  }

  /// A stand-in HTTP proxy. It records every request head, then answers
  /// with `status`; on 200 it tunnels to the requested address.
  async fn fake_proxy(status: u16) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
      while let Ok((mut client, _)) = listener.accept().await {
        let log = log.clone();
        tokio::spawn(async move {
          let mut head = Vec::new();
          let mut byte = [0u8; 1];
          while !head.ends_with(b"\r\n\r\n") {
            if client.read(&mut byte).await.unwrap_or(0) == 0 {
              return;
            }
            head.push(byte[0]);
          }
          let head = String::from_utf8_lossy(&head).into_owned();
          let target = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("")
            .to_string();
          log.lock().unwrap().push(head);
          if status != 200 {
            let _ = client
              .write_all(format!("HTTP/1.1 {status} No\r\n\r\n").as_bytes())
              .await;
            return;
          }
          let Ok(mut upstream) = TcpStream::connect(target).await else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad\r\n\r\n").await;
            return;
          };
          let _ = client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
          let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
      }
    });
    (port, seen)
  }

  fn via(port: u16, credentials: &str) -> Option<Arc<UpstreamProxy>> {
    Some(Arc::new(
      UpstreamProxy::parse(&format!("http://{credentials}127.0.0.1:{port}")).unwrap(),
    ))
  }

  #[tokio::test]
  async fn connections_leave_through_the_upstream_proxy() {
    let echo = echo_server().await;
    let (port, seen) = fake_proxy(200).await;
    let guard = GuardProxy::start(NetworkPolicy::AllowPrivate, via(port, "us%40er:p%3Ass@"))
      .await
      .unwrap();
    let (code, mut stream) = ask(guard.addr(), &[1, 127, 0, 0, 1], echo).await;
    assert_eq!(code, REPLY_OK);
    stream.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello");
    let heads = seen.lock().unwrap();
    assert!(heads[0].starts_with(&format!("CONNECT 127.0.0.1:{echo} HTTP/1.1")));
    // "us@er:p:ss", base64 encoded.
    assert!(
      heads[0].contains("Proxy-Authorization: Basic dXNAZXI6cDpzcw=="),
      "{}",
      heads[0]
    );
  }

  #[tokio::test]
  async fn names_are_left_for_the_proxy_to_resolve() {
    let (port, seen) = fake_proxy(502).await;
    let guard = GuardProxy::start(NetworkPolicy::PublicOnly, via(port, ""))
      .await
      .unwrap();
    // `.invalid` never resolves, so a local lookup would fail first.
    let (code, _) = ask(guard.addr(), &name("example.invalid"), 443).await;
    assert_eq!(code, REPLY_FAILURE);
    let heads = seen.lock().unwrap();
    assert!(heads[0].starts_with("CONNECT example.invalid:443 HTTP/1.1"));
    assert!(!heads[0].contains("Proxy-Authorization"));
  }

  #[tokio::test]
  async fn policy_still_applies_before_the_proxy_is_asked() {
    let (port, seen) = fake_proxy(200).await;
    let guard = GuardProxy::start(NetworkPolicy::PublicOnly, via(port, ""))
      .await
      .unwrap();
    for address in [
      vec![1, 127, 0, 0, 1],
      vec![1, 169, 254, 169, 254],
      name("localhost"),
      name("metadata.google.internal"),
    ] {
      let (code, _) = ask(guard.addr(), &address, 80).await;
      assert_eq!(code, REPLY_NOT_ALLOWED, "{address:?} should be refused");
    }
    assert!(seen.lock().unwrap().is_empty());
  }

  #[tokio::test]
  async fn a_proxy_that_refuses_or_is_down_fails_the_connection() {
    let (port, _) = fake_proxy(407).await;
    let guard = GuardProxy::start(NetworkPolicy::AllowPrivate, via(port, ""))
      .await
      .unwrap();
    let (code, _) = ask(guard.addr(), &name("example.com"), 80).await;
    assert_eq!(code, REPLY_FAILURE);

    // Nothing listens on the port a closed listener held.
    let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
      .await
      .unwrap()
      .local_addr()
      .unwrap()
      .port();
    let guard = GuardProxy::start(NetworkPolicy::AllowPrivate, via(dead, ""))
      .await
      .unwrap();
    let (code, _) = ask(guard.addr(), &name("example.com"), 80).await;
    assert_eq!(code, REPLY_FAILURE);
  }

  #[test]
  fn proxy_urls_are_parsed() {
    assert!(UpstreamProxy::parse("http://proxy.example:3128").is_ok());
    assert_eq!(
      UpstreamProxy::parse("http://proxy.example").unwrap().port,
      80
    );
    assert!(UpstreamProxy::parse("http://u:p@127.0.0.1:8080")
      .unwrap()
      .auth
      .is_some());
    for bad in [
      "socks5://127.0.0.1:1080",
      "https://p.example",
      "proxy",
      "http://",
    ] {
      assert!(UpstreamProxy::parse(bad).is_err(), "{bad}");
    }
  }
}
