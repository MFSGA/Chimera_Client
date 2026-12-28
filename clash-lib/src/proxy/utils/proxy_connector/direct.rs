use super::*;

#[derive(Clone, Debug, Default)]
pub struct DirectConnector {
    path_source: Option<NetworkPathSource>,
}

impl DirectConnector {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_path_source(path_source: NetworkPathSource) -> Self {
        Self {
            path_source: Some(path_source),
        }
    }

    fn enforce_global_ipv6(
        address: &str,
        addresses: Vec<IpAddr>,
        ipv6_enabled: bool,
    ) -> std::io::Result<Vec<IpAddr>> {
        if ipv6_enabled {
            return Ok(addresses);
        }

        let had_ipv6 = addresses.iter().any(IpAddr::is_ipv6);
        let addresses = addresses
            .into_iter()
            .filter(IpAddr::is_ipv4)
            .collect::<Vec<_>>();
        if addresses.is_empty() && had_ipv6 {
            Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!(
                    "IPv6 is disabled and address `{address}` has no IPv4 endpoint"
                ),
            ))
        } else {
            Ok(addresses)
        }
    }

    #[cfg(test)]
    fn endpoint_path(
        iface: Option<&OutboundInterface>,
        family: AddressFamily,
        observations: &[PathCandidateObservation],
        network_generation: u64,
        base_intent: &NetworkIntentSnapshot,
    ) -> std::io::Result<Option<NetworkPath>> {
        Ok(Self::endpoint_paths(
            iface,
            family,
            observations,
            network_generation,
            base_intent,
        )?
        .into_iter()
        .next())
    }

    #[cfg(test)]
    fn endpoint_paths(
        iface: Option<&OutboundInterface>,
        family: AddressFamily,
        observations: &[PathCandidateObservation],
        network_generation: u64,
        base_intent: &NetworkIntentSnapshot,
    ) -> std::io::Result<Vec<NetworkPath>> {
        let (paths, selected, rejected) = Self::endpoint_paths_with_selection(
            iface,
            family,
            observations,
            network_generation,
            base_intent,
        )?;
        if iface.is_some() && selected.is_none() {
            let candidate_paths = paths.iter().map(|path| path.id.clone()).collect();
            return Err(ProxyEndpointConnectError {
                local_failure: LocalDialFailure::None,
                kind: std::io::ErrorKind::NetworkUnreachable,
                message: format!(
                    "required proxy endpoint path unavailable for {family:?}"
                ),
                candidate_paths,
                attempted_paths: Vec::new(),
                rejected,
            }
            .into_io_error());
        }
        Ok(paths)
    }

    fn endpoint_paths_with_selection(
        iface: Option<&OutboundInterface>,
        family: AddressFamily,
        observations: &[PathCandidateObservation],
        network_generation: u64,
        base_intent: &NetworkIntentSnapshot,
    ) -> std::io::Result<(
        Vec<NetworkPath>,
        Option<crate::app::flow::NetworkPathId>,
        Vec<crate::app::flow::CandidateRejection>,
    )> {
        let mut intent = base_intent.clone();
        if let Some(iface) = iface {
            intent.intents.push(PathIntent {
                strength: IntentStrength::Require,
                target: PathTarget::Interface(InterfaceId {
                    name: iface.name.clone(),
                    index: iface.index,
                }),
            });
        }
        let result = compile_path_plan(
            observations,
            &intent,
            network_generation,
            RouteDecision {
                outbound: "PROXY_ENDPOINT".to_owned(),
                rule: None,
            },
            Some(family),
        );
        let selected = result.decision.selected.clone();
        let selected_path_id = selected.clone();
        let mut candidates = result.plan.candidates;
        if let Some(selected) = selected
            && let Some(index) = candidates
                .iter()
                .position(|candidate| candidate.id == selected)
        {
            candidates.swap(0, index);
        }
        Ok((candidates, selected_path_id, result.decision.rejected))
    }

    /// Resolve once, then make at most three bounded socket attempts over the
    /// eligible family/path pairs. A successful attempt drops pending futures;
    /// a failed attempt immediately advances the queue. Hard requirements do
    /// not gain a system-route fallback.
    pub async fn connect_stream_with_path_selection_result(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        selection: &DirectPathSelection,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> std::io::Result<(AnyStream, Option<crate::app::flow::NetworkPathId>)> {
        let deadline = tokio::time::Instant::now() + DIRECT_TCP_TOTAL_BUDGET;
        let addresses = if let Ok(ip) = address.parse() {
            vec![ip]
        } else {
            tokio::time::timeout_at(
                deadline,
                resolver.resolve_all(address, false),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    DialDnsError::Timeout("DIRECT TCP DNS resolution exceeded the 5 second attempt budget"),
                )
            })?
            .map_err(|error| new_io_error(DialDnsError::Resolve(error.to_string())))?
        };
        let ipv6_enabled = !addresses.iter().any(IpAddr::is_ipv6) || resolver.ipv6();
        let addresses = Self::enforce_global_ipv6(address, addresses, ipv6_enabled)?;
        if addresses.is_empty() {
            return Err(new_io_error(DialDnsError::NoAddress));
        }

        let endpoints = interleave_ip_families(addresses)
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect::<Vec<_>>();
        let planned_attempts =
            build_direct_stream_attempts(&endpoints, selection, iface);
        if planned_attempts.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "required network path unavailable for every resolved address family",
            ));
        }

        let first_family = AddressFamily::from(planned_attempts[0].endpoint.ip());
        let ambiguous_first_family = planned_attempts[0].path.is_some()
            && selection.for_family(first_family).is_none()
            && selection.candidates_for_family(first_family).len() > 1;
        let initial_count = if ambiguous_first_family {
            DIRECT_TCP_PARALLEL_LIMIT
        } else {
            1
        };
        let mut errors = Vec::new();
        let mut local_failure = LocalDialFailure::default();
        let outcome = run_direct_stream_attempts::<tokio::net::TcpStream, _, _>(
            planned_attempts,
            initial_count,
            DIRECT_TCP_PARALLEL_LIMIT,
            DIRECT_TCP_HEDGE_DELAY,
            deadline,
            |attempts, attempt| {
                push_direct_stream_attempt(
                    attempts,
                    attempt,
                    resolver.clone(),
                    iface.cloned(),
                    #[cfg(target_os = "linux")]
                    packet_mark,
                );
            },
            |attempt, error| {
                local_failure.observe(error);
                errors.push(format!(
                    "{} via {}: {error}",
                    attempt.endpoint,
                    attempt.path.as_ref().map_or_else(
                        || "system route".to_owned(),
                        |path| {
                            format!(
                                "{}#{}",
                                path.id.interface.name, path.id.interface.index
                            )
                        },
                    )
                ));
                trace!(
                    endpoint = %attempt.endpoint,
                    path = ?attempt.path.as_ref().map(|path| &path.id),
                    error = %error,
                    "DIRECT TCP path attempt failed"
                );
            },
        )
        .await;

        match outcome {
            DirectStreamAttemptOutcome::Connected { attempt, stream } => {
                if let Some(path) = &attempt.path {
                    trace!(
                        endpoint = %attempt.endpoint,
                        interface = %path.id.interface.name,
                        interface_index = path.id.interface.index,
                        family = ?path.id.family,
                        network_generation = path.id.network_generation,
                        "DIRECT TCP path attempt won"
                    );
                } else {
                    trace!(endpoint = %attempt.endpoint, "DIRECT TCP system-route attempt won");
                }
                let path_id = attempt.path.map(|path| path.id);
                Ok((Box::new(stream) as _, path_id))
            }
            DirectStreamAttemptOutcome::Exhausted { timed_out } => {
                if timed_out {
                    errors
                        .push("total DIRECT TCP attempt budget expired".to_owned());
                }
                let message = format!(
                    "DIRECT TCP path attempts exhausted: {}",
                    errors.join("; ")
                );
                if local_failure != LocalDialFailure::None {
                    Err(new_io_error(LocalDialError(message, local_failure)))
                } else {
                    Err(new_io_error(message))
                }
            }
        }
    }
}

type DirectStreamAttemptFutures<T> = FuturesUnordered<
    futures::future::BoxFuture<'static, (DirectStreamAttempt, std::io::Result<T>)>,
>;

enum DirectStreamAttemptOutcome<T> {
    Connected {
        attempt: DirectStreamAttempt,
        stream: T,
    },
    Exhausted {
        timed_out: bool,
    },
}

async fn run_direct_stream_attempts<T, StartAttempt, OnFailure>(
    planned_attempts: Vec<DirectStreamAttempt>,
    initial_attempt_count: usize,
    parallel_limit: usize,
    hedge_delay: Duration,
    deadline: tokio::time::Instant,
    mut start_attempt: StartAttempt,
    mut on_failure: OnFailure,
) -> DirectStreamAttemptOutcome<T>
where
    T: Send + 'static,
    StartAttempt: FnMut(&mut DirectStreamAttemptFutures<T>, DirectStreamAttempt),
    OnFailure: FnMut(&DirectStreamAttempt, &std::io::Error),
{
    assert!(parallel_limit > 0, "attempt limit must be non-zero");

    let mut next_attempt = 0;
    let mut active = DirectStreamAttemptFutures::new();
    let initial_limit = initial_attempt_count.max(1).min(parallel_limit);
    while next_attempt < planned_attempts.len() && active.len() < initial_limit {
        start_attempt(&mut active, planned_attempts[next_attempt].clone());
        next_attempt += 1;
    }
    let mut next_hedge = tokio::time::Instant::now() + hedge_delay;

    loop {
        if active.is_empty() && next_attempt >= planned_attempts.len() {
            return DirectStreamAttemptOutcome::Exhausted { timed_out: false };
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => {
                return DirectStreamAttemptOutcome::Exhausted { timed_out: true };
            }
            result = active.next(), if !active.is_empty() => {
                let Some((attempt, result)) = result else { continue };
                match result {
                    Ok(stream) => {
                        return DirectStreamAttemptOutcome::Connected { attempt, stream };
                    }
                    Err(error) => {
                        on_failure(&attempt, &error);
                        if next_attempt < planned_attempts.len()
                            && active.len() < parallel_limit
                        {
                            start_attempt(
                                &mut active,
                                planned_attempts[next_attempt].clone(),
                            );
                            next_attempt += 1;
                            next_hedge = tokio::time::Instant::now() + hedge_delay;
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(next_hedge),
                if next_attempt < planned_attempts.len()
                    && active.len() < parallel_limit =>
            {
                start_attempt(
                    &mut active,
                    planned_attempts[next_attempt].clone(),
                );
                next_attempt += 1;
                next_hedge = tokio::time::Instant::now() + hedge_delay;
            }
        }
    }
}

fn push_direct_stream_attempt(
    attempts: &mut FuturesUnordered<
        futures::future::BoxFuture<
            'static,
            (DirectStreamAttempt, std::io::Result<tokio::net::TcpStream>),
        >,
    >,
    attempt: DirectStreamAttempt,
    resolver: ThreadSafeDNSResolver,
    iface: Option<OutboundInterface>,
    #[cfg(target_os = "linux")] packet_mark: Option<u32>,
) {
    attempts.push(
        async move {
            let result = if attempt.endpoint.is_ipv6() && !resolver.ipv6() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "IPv6 is disabled before DIRECT TCP socket creation",
                ))
            } else if let Some(path) = attempt.path.as_ref() {
                match (
                    crate::proxy::direct::outbound_interface_for_path(
                        path,
                        iface.as_ref(),
                    ),
                    crate::proxy::direct::source_socket_addr(path),
                ) {
                    (Ok(selected_iface), Ok(source)) => {
                        new_protected_tcp_stream_with_source(
                            attempt.endpoint,
                            &selected_iface,
                            source,
                            #[cfg(target_os = "linux")]
                            packet_mark,
                        )
                        .await
                    }
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            } else {
                new_protected_tcp_stream(
                    attempt.endpoint,
                    iface.as_ref(),
                    #[cfg(target_os = "linux")]
                    packet_mark,
                )
                .await
            };
            (attempt, result)
        }
        .boxed(),
    );
}

/// A name can resolve to both local and remote addresses. Preserve the
/// interleaved endpoint order and give an unpinned loopback its system route
/// in the first round, without consuming physical path attempts first.
fn build_direct_stream_attempts(
    endpoints: &[SocketAddr],
    selection: &DirectPathSelection,
    iface: Option<&OutboundInterface>,
) -> Vec<DirectStreamAttempt> {
    let allow_system = !selection.required && iface.is_none();
    let local =
        |addr: &SocketAddr| allow_system && addr.ip().to_canonical().is_loopback();
    let first = endpoints.first();
    // With no usable observed routes keep the resolver's first answer first,
    // even when a later answer is a loopback in another family.
    let system_only = allow_system
        && endpoints.iter().all(|addr| {
            local(addr)
                || selection
                    .candidates_for_family(AddressFamily::from(addr.ip()))
                    .is_empty()
        });
    let mut attempts = Vec::with_capacity(DIRECT_TCP_ATTEMPT_LIMIT);
    for round in 0..DIRECT_TCP_ATTEMPT_LIMIT {
        let before = attempts.len();
        for endpoint in endpoints {
            let path = if local(endpoint) || (system_only && first == Some(endpoint))
            {
                if round != 0 {
                    continue;
                }
                None
            } else if let Some(path) = selection
                .candidates_for_family(AddressFamily::from(endpoint.ip()))
                .get(round)
            {
                Some(path.clone())
            } else {
                continue;
            };
            attempts.push(DirectStreamAttempt {
                endpoint: *endpoint,
                path,
            });
            if attempts.len() == DIRECT_TCP_ATTEMPT_LIMIT {
                return attempts;
            }
        }
        if attempts.len() == before {
            break;
        }
    }
    // Keep the existing preference fallback, without dialing a loopback twice.
    if !system_only
        && !selection.required
        && let Some(endpoint) =
            first.filter(|addr| !addr.ip().to_canonical().is_loopback())
    {
        attempts.push(DirectStreamAttempt {
            endpoint: *endpoint,
            path: None,
        });
    }
    attempts
}

fn build_proxy_endpoint_attempts(
    endpoint_candidates: &[(SocketAddr, Vec<NetworkPath>)],
    allow_system_route: bool,
) -> Vec<DirectStreamAttempt> {
    let max_paths = endpoint_candidates
        .iter()
        .map(|(_, paths)| paths.len())
        .max()
        .unwrap_or_default();
    let mut attempts = Vec::new();
    let has_observed_candidates = max_paths > 0;
    let path_attempt_limit = if allow_system_route && has_observed_candidates {
        PROXY_ENDPOINT_TCP_ATTEMPT_LIMIT.saturating_sub(1)
    } else {
        PROXY_ENDPOINT_TCP_ATTEMPT_LIMIT
    };

    // Try one candidate from each address family before trying a second
    // interface in the first family. This keeps a large DNS answer set from
    // starving another usable family.
    'path_rounds: for path_index in 0..max_paths {
        for (endpoint, paths) in endpoint_candidates {
            if let Some(path) = paths.get(path_index) {
                attempts.push(DirectStreamAttempt {
                    endpoint: *endpoint,
                    path: Some(path.clone()),
                });
                if attempts.len() >= path_attempt_limit {
                    break 'path_rounds;
                }
            }
        }
    }

    if allow_system_route {
        for (endpoint, _) in endpoint_candidates {
            attempts.push(DirectStreamAttempt {
                endpoint: *endpoint,
                path: None,
            });
            if attempts.len() >= PROXY_ENDPOINT_TCP_ATTEMPT_LIMIT {
                break;
            }
        }
    }

    attempts.truncate(PROXY_ENDPOINT_TCP_ATTEMPT_LIMIT);
    attempts
}

/// Local UDP forwarders must not fail because an unrelated external
/// network changed. Explicit interface binding and all other destinations
/// must be checked against the same observed epoch used to plan the dial.
fn requires_proxy_udp_generation_check(
    target: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
) -> bool {
    iface.is_some()
        || target.is_none_or(|addr| !uses_local_or_group_route(addr.ip()))
}

async fn ensure_proxy_udp_generation(
    status: &SharedNetworkStatus,
    planned: u64,
) -> std::io::Result<()> {
    if status
        .read()
        .await
        .shadow_path_snapshot()
        .map(|snapshot| snapshot.0)
        != Some(planned)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "proxy UDP network changed while opening a socket",
        ));
    }
    Ok(())
}

fn requires_proxy_endpoint_generation_check(
    attempt: &DirectStreamAttempt,
    iface: Option<&OutboundInterface>,
) -> bool {
    attempt.path.is_some() || iface.is_some() || !attempt.endpoint.ip().is_loopback()
}

fn push_proxy_endpoint_stream_attempt(
    attempts: &mut FuturesUnordered<
        futures::future::BoxFuture<
            'static,
            (DirectStreamAttempt, std::io::Result<tokio::net::TcpStream>),
        >,
    >,
    attempt: DirectStreamAttempt,
    resolver: ThreadSafeDNSResolver,
    iface: Option<OutboundInterface>,
    generation_status: Option<(u64, SharedNetworkStatus)>,
    #[cfg(target_os = "linux")] packet_mark: Option<u32>,
) {
    attempts.push(
        async move {
            let result = if attempt.endpoint.is_ipv6() && !resolver.ipv6() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "IPv6 is disabled before proxy endpoint TCP socket creation",
                ))
            } else if let Some(path) = attempt.path.as_ref() {
                match (
                    crate::proxy::direct::outbound_interface_for_path(
                        path,
                        iface.as_ref(),
                    ),
                    crate::proxy::direct::source_socket_addr(path),
                ) {
                    (Ok(selected_iface), Ok(source)) => {
                        new_protected_tcp_stream_with_source(
                            attempt.endpoint,
                            &selected_iface,
                            source,
                            #[cfg(target_os = "linux")]
                            packet_mark,
                        )
                        .await
                        .and_then(|stream| {
                            let local = stream.local_addr()?;
                            if local.ip() != source.ip() {
                                return Err(new_io_error(format!(
                                    "proxy endpoint socket used unexpected local address {} (requested {})",
                                    local.ip(),
                                    source.ip()
                                )));
                            }
                            Ok(stream)
                        })
                    }
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            } else {
                new_protected_tcp_stream(
                    attempt.endpoint,
                    iface.as_ref(),
                    #[cfg(target_os = "linux")]
                    packet_mark,
                )
                .await
            };

            // An unpinned loopback TCP connection never traverses the observed
            // outbound network. A concurrent OS route/sampler update must not
            // invalidate that connection (notably in cross-architecture CI).
            // Explicitly pinned sockets and non-loopback endpoints still fail
            // closed if their network generation changes during the dial.
            let check_generation =
                requires_proxy_endpoint_generation_check(&attempt, iface.as_ref());
            let result = match (result, generation_status.as_ref().filter(|_| check_generation)) {
                (Ok(stream), Some((planned, status)))
                    if status
                        .read()
                        .await
                        .shadow_path_snapshot()
                        .map(|snapshot| snapshot.0)
                        != Some(*planned) =>
                {
                    drop(stream);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "proxy endpoint dial completed on a stale network path",
                    ))
                }
                (result, _) => result,
            };
            (attempt, result)
        }
        .boxed(),
    );
}

pub static GLOBAL_DIRECT_CONNECTOR: LazyLock<Arc<dyn RemoteConnector>> =
    LazyLock::new(global_direct_connector);

fn global_direct_connector() -> Arc<dyn RemoteConnector> {
    Arc::new(DirectConnector::new())
}

fn interleave_ip_families(addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    let prefer_ipv6 = addresses.first().is_some_and(IpAddr::is_ipv6);
    let (mut ipv4, mut ipv6): (VecDeque<_>, VecDeque<_>) =
        addresses.into_iter().partition(IpAddr::is_ipv4);
    let mut ordered = Vec::with_capacity(ipv4.len() + ipv6.len());

    while !ipv4.is_empty() || !ipv6.is_empty() {
        let (primary, secondary) = if prefer_ipv6 {
            (&mut ipv6, &mut ipv4)
        } else {
            (&mut ipv4, &mut ipv6)
        };
        if let Some(address) = primary.pop_front() {
            ordered.push(address);
        }
        if let Some(address) = secondary.pop_front() {
            ordered.push(address);
        }
    }
    ordered
}

fn uses_local_or_group_route(address: IpAddr) -> bool {
    address.is_loopback() || address.is_unspecified() || address.is_multicast()
}

impl DirectConnector {
    async fn connect_proxy_endpoint_udp_socket(
        &self,
        resolver: &ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        options: UdpSocketConnectOptions,
    ) -> std::io::Result<(tokio::net::UdpSocket, NetworkPoolContext)> {
        let UdpSocketConnectOptions {
            udp_recv_buffer_size,
            mut pool_context,
        } = options;
        let ipv6_enabled = resolver.ipv6();
        let path_snapshot = if let Some(source) = self.path_source.as_ref() {
            source
                .snapshot()
                .await
                .filter(|(_, _, tun_enabled, _, _)| !tun_enabled)
        } else {
            None
        };
        let target = destination
            .ip()
            .map(|ip| SocketAddr::new(ip, destination.port()));
        let generation_only_local_route = iface.is_none()
            && target.is_some_and(|target| target.ip().is_loopback());
        let check_epoch = requires_proxy_udp_generation_check(target, iface);
        if check_epoch
            && let Some((planned, _, _, status, _)) = path_snapshot.as_ref()
        {
            // A caller's pre-dial pool context is not a lease on an epoch.
            // Reject an out-of-date context before trying any physical NIC.
            if pool_context
                .network_generation
                .is_some_and(|value| value != *planned)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "proxy UDP pool context changed before socket creation",
                ));
            }
            ensure_proxy_udp_generation(status, *planned).await?;
        }
        let mut selected_path = None;
        let socket = if let (Some(path_snapshot), Some(target)) =
            (path_snapshot.as_ref(), target)
            && !uses_local_or_group_route(target.ip())
        {
            let (generation, observations, _, status, intent) = path_snapshot;
            let (mut candidates, selected, rejected) =
                Self::endpoint_paths_with_selection(
                    iface,
                    AddressFamily::from(target.ip()),
                    observations,
                    *generation,
                    intent,
                )?;
            if iface.is_some() && selected.is_none() {
                return Err(ProxyEndpointConnectError {
                    local_failure: LocalDialFailure::None,
                    kind: std::io::ErrorKind::NetworkUnreachable,
                    message: format!(
                        "required proxy UDP path unavailable for {:?}",
                        AddressFamily::from(target.ip()),
                    ),
                    candidate_paths: candidates
                        .iter()
                        .map(|path| path.id.clone())
                        .collect(),
                    attempted_paths: Vec::new(),
                    rejected,
                }
                .into_io_error());
            }
            let mut endpoint_rejected_paths = rejected;
            if let Some(eligible) = pool_context.eligible_path_ids.as_ref() {
                for path in candidates
                    .iter()
                    .filter(|path| !eligible.contains(&path.id))
                {
                    endpoint_rejected_paths.push(
                        crate::app::flow::CandidateRejection {
                            path: path.id.clone(),
                            reason:
                                crate::app::flow::PathRejectionReason::Unavailable,
                            intent_index: None,
                        },
                    );
                }
                candidates.retain(|path| eligible.contains(&path.id));
            }
            candidates.truncate(PROXY_UDP_PATH_ATTEMPT_LIMIT);
            let endpoint_candidate_paths =
                candidates.iter().map(|path| path.id.clone()).collect();
            let mut endpoint_attempted_paths = Vec::new();

            let required = iface.is_some()
                || intent
                    .intents
                    .iter()
                    .any(|entry| entry.strength == IntentStrength::Require);
            let mut errors = Vec::new();
            let mut last_error_kind = None;
            let mut local_failure = LocalDialFailure::default();
            let mut selected_socket = None;
            for path in candidates {
                if !endpoint_attempted_paths.contains(&path.id) {
                    endpoint_attempted_paths.push(path.id.clone());
                }
                let attempt = async {
                    let selected_iface =
                        crate::proxy::direct::outbound_interface_for_path(
                            &path,
                            iface,
                        )?;
                    let source =
                        crate::proxy::direct::source_socket_addr(&path)?;
                    let socket = new_protected_udp_socket(
                        Some(source),
                        Some(&selected_iface),
                        #[cfg(target_os = "linux")]
                        so_mark,
                        Some(target),
                        ipv6_enabled,
                    )
                    .await?;
                    let local = socket.local_addr()?;
                    if local.ip() != source.ip() {
                        return Err(new_io_error(format!(
                            "proxy UDP socket used unexpected local address {} (requested {})",
                            local.ip(),
                            source.ip()
                        )));
                    }
                    ensure_proxy_udp_generation(status, *generation).await?;
                    Ok::<_, std::io::Error>(socket)
                }
                .await;
                match attempt {
                    Ok(socket) => {
                        selected_path = Some(path);
                        selected_socket = Some(socket);
                        break;
                    }
                    Err(error) => {
                        ensure_proxy_udp_generation(status, *generation).await?;
                        local_failure.observe(&error);
                        last_error_kind = Some(error.kind());
                        if let Some(reporter) = pool_context.reporter.as_ref() {
                            reporter
                                .capture_scoped(
                                    crate::app::runtime_state::TrafficKind::ProxyEndpointUdp,
                                    Some(path.id.clone()),
                                    Some(destination.clone()),
                                )
                                .failed(error.kind());
                        }
                        errors.push(error.to_string());
                    }
                }
            }

            if let Some(socket) = selected_socket {
                socket
            } else if required {
                return Err(ProxyEndpointConnectError {
                    local_failure,
                    kind: last_error_kind
                        .unwrap_or(std::io::ErrorKind::NetworkUnreachable),
                    message: format!(
                        "required proxy UDP path unavailable after {} bounded attempts: {}",
                        PROXY_UDP_PATH_ATTEMPT_LIMIT,
                        errors.join("; ")
                    ),
                    candidate_paths: endpoint_candidate_paths,
                    attempted_paths: endpoint_attempted_paths,
                    rejected: endpoint_rejected_paths,
                }
                .into_io_error());
            } else {
                new_protected_udp_socket(
                    src,
                    iface,
                    #[cfg(target_os = "linux")]
                    so_mark,
                    Some(target),
                    ipv6_enabled,
                )
                .await
                .map_err(|error| {
                    local_failure.observe(&error);
                    ProxyEndpointConnectError {
                        local_failure,
                        kind: error.kind(),
                        message: format!(
                            "proxy UDP system-route fallback failed: {error}"
                        ),
                        candidate_paths: endpoint_candidate_paths,
                        attempted_paths: endpoint_attempted_paths,
                        rejected: endpoint_rejected_paths,
                    }
                    .into_io_error()
                })?
            }
        } else {
            new_protected_udp_socket(
                src,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
                target,
                ipv6_enabled,
            )
            .await?
        };
        if let Some(requested_bytes) = udp_recv_buffer_size {
            set_udp_socket_receive_buffer_size(&socket, requested_bytes)?;
        }
        // The selected-socket attempt checks the epoch after bind, but a
        // preference fallback, OS-routed socket or a failed candidate path
        // can also span a network update. Fail closed *before* publishing
        // either the datagram or its reported path identity.
        if check_epoch
            && let Some((planned, _, _, status, _)) = path_snapshot.as_ref()
        {
            ensure_proxy_udp_generation(status, *planned).await?;
        }
        pool_context.path_id = selected_path.as_ref().map(|path| path.id.clone());
        pool_context.network_generation = selected_path
            .as_ref()
            .map(|path| path.id.network_generation)
            .or_else(|| path_snapshot.as_ref().map(|(generation, ..)| *generation))
            .or(pool_context.network_generation);
        pool_context.generation_only_local_route = generation_only_local_route;
        pool_context.direct_local_route_pooling_supported = true;
        Ok((socket, pool_context))
    }
}

fn set_udp_socket_receive_buffer_size(
    socket: &tokio::net::UdpSocket,
    requested_bytes: usize,
) -> std::io::Result<usize> {
    let socket_ref = socket2::SockRef::from(socket);
    socket_ref
        .set_recv_buffer_size(requested_bytes)
        .map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "failed to set Hysteria2 UDP receive buffer to {requested_bytes} bytes: {error}"
                ),
            )
        })?;
    let effective_bytes = socket_ref.recv_buffer_size().map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "failed to read Hysteria2 UDP receive buffer after requesting {requested_bytes} bytes: {error}"
            ),
        )
    })?;
    tracing::debug!(
        requested_bytes,
        effective_bytes,
        "configured Hysteria2 UDP receive buffer"
    );
    Ok(effective_bytes)
}

#[cfg(feature = "hysteria")]
fn recommended_hysteria2_udp_recv_buffer_size(
    quic_connections: usize,
) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        (quic_connections >= 2).then_some(1024 * 1024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = quic_connections;
        None
    }
}

#[async_trait]
impl RemoteConnector for DirectConnector {
    #[cfg(feature = "hysteria")]
    fn clone_for_port_hopping(&self) -> Option<Arc<dyn RemoteConnector>> {
        Some(Arc::new(self.clone()))
    }

    fn supports_generation_only_local_route_pooling(&self) -> bool {
        true
    }

    #[cfg(feature = "hysteria")]
    fn recommended_hysteria2_udp_recv_buffer_size(
        &self,
        quic_connections: usize,
    ) -> Option<usize> {
        recommended_hysteria2_udp_recv_buffer_size(quic_connections)
    }

    async fn network_generation(&self) -> Option<u64> {
        self.path_source
            .as_ref()?
            .snapshot()
            .await
            .map(|(generation, ..)| generation)
    }

    async fn connection_pool_context(
        &self,
        iface: Option<&OutboundInterface>,
    ) -> NetworkPoolContext {
        let Some(source) = self.path_source.as_ref() else {
            return NetworkPoolContext {
                direct_local_route_pooling_supported: true,
                ..Default::default()
            };
        };
        let Some((generation, observations, tun_enabled, status, base_intent)) =
            source.snapshot().await
        else {
            return NetworkPoolContext {
                direct_local_route_pooling_supported: true,
                ..NetworkPoolContext::for_generation(None)
            };
        };
        if tun_enabled {
            return NetworkPoolContext {
                direct_local_route_pooling_supported: true,
                ..NetworkPoolContext::for_generation(Some(generation))
            };
        }

        let mut intent = base_intent;
        if let Some(iface) = iface {
            intent.intents.push(PathIntent {
                strength: IntentStrength::Require,
                target: PathTarget::Interface(InterfaceId {
                    name: iface.name.clone(),
                    index: iface.index,
                }),
            });
        }
        let mut eligible_path_ids = HashSet::new();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let plan = compile_path_plan(
                &observations,
                &intent,
                generation,
                RouteDecision {
                    outbound: "PROXY_ENDPOINT".to_owned(),
                    rule: None,
                },
                Some(family),
            );
            eligible_path_ids
                .extend(plan.plan.candidates.into_iter().map(|path| path.id));
        }
        {
            let mut status = status.write().await;
            eligible_path_ids.retain(|path| !status.path_is_unavailable(path));
        }
        NetworkPoolContext {
            network_generation: Some(generation),
            path_id: None,
            eligible_path_ids: Some(eligible_path_ids),
            generation_only_local_route: false,
            direct_local_route_pooling_supported: true,
            reporter: source.traffic_reporter().await,
        }
    }

    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<AnyStream> {
        let pool_context = self.connection_pool_context(iface).await;
        self.connect_stream_with_pool_context(
            resolver,
            address,
            port,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
            pool_context,
        )
        .await
        .map(|(stream, _)| stream)
    }

    async fn connect_stream_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        mut pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyStream, NetworkPoolContext)> {
        let deadline = tokio::time::Instant::now() + PROXY_ENDPOINT_TCP_TOTAL_BUDGET;
        let addresses = if let Ok(ip) = address.parse() {
            vec![ip]
        } else {
            tokio::time::timeout_at(
                deadline,
                resolver.resolve_all(address, false),
            )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        DialDnsError::Timeout("proxy endpoint DNS resolution exceeded the 5 second attempt budget"),
                    )
                })?
                .map_err(|error| {
                    new_io_error(DialDnsError::Resolve(error.to_string()))
                })?
        };
        let ipv6_enabled = !addresses.iter().any(IpAddr::is_ipv6) || resolver.ipv6();
        let addresses = Self::enforce_global_ipv6(address, addresses, ipv6_enabled)?;
        if addresses.is_empty() {
            return Err(new_io_error(DialDnsError::NoAddress));
        }

        let path_snapshot = if let Some(source) = self.path_source.as_ref() {
            tokio::time::timeout_at(deadline, source.snapshot())
                .await
                .map_err(|_| {
                    ProxyEndpointConnectError {
                        local_failure: LocalDialFailure::None,
                        kind: std::io::ErrorKind::TimedOut,
                        message: "proxy endpoint path snapshot exceeded the 5 second attempt budget"
                            .to_owned(),
                        candidate_paths: pool_context
                            .eligible_path_ids
                            .clone()
                            .map(|paths| paths.into_iter().collect())
                            .unwrap_or_default(),
                        attempted_paths: Vec::new(),
                        rejected: Vec::new(),
                    }
                    .into_io_error()
                })?
        } else {
            None
        };
        if path_snapshot.is_none() && pool_context.eligible_path_ids.is_some() {
            return Err(ProxyEndpointConnectError {
                local_failure: LocalDialFailure::None,
                kind: std::io::ErrorKind::Interrupted,
                message: "proxy endpoint network snapshot disappeared before dial"
                    .to_owned(),
                candidate_paths: pool_context
                    .eligible_path_ids
                    .clone()
                    .map(|paths| paths.into_iter().collect())
                    .unwrap_or_default(),
                attempted_paths: Vec::new(),
                rejected: Vec::new(),
            }
            .into_io_error());
        }
        let planning_snapshot =
            path_snapshot.as_ref().filter(|snapshot| !snapshot.2);

        let mut endpoints = interleave_ip_families(addresses)
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect::<Vec<_>>();
        let mut seen_endpoints = HashSet::new();
        endpoints.retain(|endpoint| seen_endpoints.insert(*endpoint));
        endpoints.truncate(PROXY_ENDPOINT_TCP_ADDRESS_LIMIT);
        let mut endpoint_candidates = Vec::with_capacity(endpoints.len());
        let mut planning_errors = Vec::new();
        let mut candidate_paths = Vec::new();
        let mut rejected_paths = Vec::new();
        let mut found_first_path_candidates = false;
        let mut first_candidates_ambiguous = false;
        for endpoint in &endpoints {
            let mut candidates = Vec::new();
            let mut has_unambiguous_winner = false;
            if !(iface.is_none() && uses_local_or_group_route(endpoint.ip()))
                && let Some((generation, observations, _, _, intent)) =
                    planning_snapshot
            {
                match Self::endpoint_paths_with_selection(
                    iface,
                    AddressFamily::from(endpoint.ip()),
                    observations,
                    *generation,
                    intent,
                ) {
                    Ok((mut paths, selected, rejected)) => {
                        if let Some(eligible) =
                            pool_context.eligible_path_ids.as_ref()
                        {
                            for path in paths
                                .iter()
                                .filter(|path| !eligible.contains(&path.id))
                            {
                                let rejection =
                                    crate::app::flow::CandidateRejection {
                                        path: path.id.clone(),
                                        reason: crate::app::flow::PathRejectionReason::Unavailable,
                                        intent_index: None,
                                    };
                                if !rejected_paths.contains(&rejection) {
                                    rejected_paths.push(rejection);
                                }
                            }
                            paths.retain(|path| eligible.contains(&path.id));
                        }
                        for path in &paths {
                            if !candidate_paths.contains(&path.id) {
                                candidate_paths.push(path.id.clone());
                            }
                        }
                        for rejection in rejected {
                            if !rejected_paths.contains(&rejection) {
                                rejected_paths.push(rejection);
                            }
                        }
                        has_unambiguous_winner =
                            selected.as_ref().is_some_and(|winner| {
                                paths.iter().any(|path| &path.id == winner)
                            });
                        candidates = paths;
                    }
                    Err(error) => {
                        planning_errors.push(format!("{endpoint}: {error}"));
                    }
                }
            }
            if !found_first_path_candidates && !candidates.is_empty() {
                first_candidates_ambiguous =
                    candidates.len() > 1 && !has_unambiguous_winner;
                found_first_path_candidates = true;
            }
            endpoint_candidates.push((*endpoint, candidates));
        }

        let has_required_intent =
            planning_snapshot
                .as_ref()
                .is_some_and(|(_, _, _, _, intent)| {
                    intent
                        .intents
                        .iter()
                        .any(|entry| entry.strength == IntentStrength::Require)
                });
        let allow_system_route = (!has_required_intent && iface.is_none())
            || (iface.is_some() && planning_snapshot.is_none());
        let planned_attempts =
            build_proxy_endpoint_attempts(&endpoint_candidates, allow_system_route);
        if planned_attempts.is_empty() {
            return Err(ProxyEndpointConnectError {
                local_failure: LocalDialFailure::None,
                kind: std::io::ErrorKind::NetworkUnreachable,
                message: format!(
                    "required proxy endpoint path unavailable within the bounded attempt plan: {}",
                    planning_errors.join("; ")
                ),
                candidate_paths,
                attempted_paths: Vec::new(),
                rejected: rejected_paths,
            }
            .into_io_error());
        }

        let generation_status = path_snapshot
            .as_ref()
            .map(|(generation, _, _, status, _)| (*generation, status.clone()));
        let mut attempts = FuturesUnordered::new();
        let mut next_attempt = 0;
        let mut attempted_paths = Vec::new();
        let initial_limit = if first_candidates_ambiguous {
            PROXY_ENDPOINT_TCP_PARALLEL_LIMIT
        } else {
            1
        };
        while next_attempt < planned_attempts.len() && attempts.len() < initial_limit
        {
            if let Some(path) = planned_attempts[next_attempt].path.as_ref()
                && !candidate_paths.contains(&path.id)
            {
                candidate_paths.push(path.id.clone());
            }
            if let Some(path) = planned_attempts[next_attempt].path.as_ref()
                && !attempted_paths.contains(&path.id)
            {
                attempted_paths.push(path.id.clone());
            }
            push_proxy_endpoint_stream_attempt(
                &mut attempts,
                planned_attempts[next_attempt].clone(),
                resolver.clone(),
                iface.cloned(),
                generation_status.clone(),
                #[cfg(target_os = "linux")]
                so_mark,
            );
            next_attempt += 1;
        }

        let mut errors = planning_errors;
        let mut last_error_kind = None;
        let mut local_failure = LocalDialFailure::default();
        let mut next_hedge =
            tokio::time::Instant::now() + PROXY_ENDPOINT_TCP_HEDGE_DELAY;
        loop {
            if attempts.is_empty() && next_attempt >= planned_attempts.len() {
                break;
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    last_error_kind = Some(std::io::ErrorKind::TimedOut);
                    errors.push("total proxy endpoint TCP attempt budget expired".to_owned());
                    break;
                }
                result = attempts.next(), if !attempts.is_empty() => {
                    let Some((attempt, result)) = result else { continue };
                    match result {
                        Ok(stream) => {
                            let dial_addr = attempt.endpoint;
                            let path_id = attempt.path.map(|path| path.id);
                            trace!(
                                endpoint = %dial_addr,
                                path = ?path_id,
                                network_generation = ?path_id.as_ref().map(|path| path.network_generation),
                                "proxy endpoint TCP attempt won"
                            );
                            pool_context.path_id = path_id.clone();
                            pool_context.network_generation = path_id
                                .as_ref()
                                .map(|path| path.network_generation)
                                .or_else(|| path_snapshot.as_ref().map(|(generation, ..)| *generation))
                                .or(pool_context.network_generation);
                            if let (Some(path_id), Some(source)) =
                                (path_id, self.path_source.as_ref())
                            {
                                let stream = observe_proxy_endpoint_stream(
                                    Box::new(stream),
                                    source,
                                    path_id,
                                    dial_addr,
                                )
                                .await;
                                return Ok((stream, pool_context));
                            }
                            return Ok((Box::new(stream) as _, pool_context));
                        }
                        Err(error) => {
                            local_failure.observe(&error);
                            last_error_kind = Some(error.kind());
                            trace!(
                                endpoint = %attempt.endpoint,
                                path = ?attempt.path.as_ref().map(|path| &path.id),
                                error = %error,
                                "proxy endpoint TCP path attempt failed"
                            );
                            if let (Some(path), Some(source)) =
                                (attempt.path.as_ref(), self.path_source.as_ref())
                                && let Some(reporter) = source.traffic_reporter().await
                            {
                                reporter
                                    .capture_scoped(
                                        crate::app::runtime_state::TrafficKind::ProxyEndpointTcp,
                                        Some(path.id.clone()),
                                        Some(SocksAddr::Ip(attempt.endpoint)),
                                    )
                                    .failed(error.kind());
                            }
                            errors.push(format!(
                                "{} via {:?}: {error}",
                                attempt.endpoint,
                                attempt.path.as_ref().map(|path| &path.id),
                            ));
                            if next_attempt < planned_attempts.len()
                                && attempts.len() < PROXY_ENDPOINT_TCP_PARALLEL_LIMIT
                            {
                                if let Some(path) = planned_attempts[next_attempt]
                                    .path
                                    .as_ref()
                                    && !attempted_paths.contains(&path.id)
                                {
                                    attempted_paths.push(path.id.clone());
                                }
                                push_proxy_endpoint_stream_attempt(
                                    &mut attempts,
                                    planned_attempts[next_attempt].clone(),
                                    resolver.clone(),
                                    iface.cloned(),
                                    generation_status.clone(),
                                    #[cfg(target_os = "linux")]
                                    so_mark,
                                );
                                next_attempt += 1;
                                next_hedge = tokio::time::Instant::now()
                                    + PROXY_ENDPOINT_TCP_HEDGE_DELAY;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(next_hedge),
                    if next_attempt < planned_attempts.len()
                        && attempts.len() < PROXY_ENDPOINT_TCP_PARALLEL_LIMIT =>
                {
                    if let Some(path) = planned_attempts[next_attempt]
                        .path
                        .as_ref()
                        && !attempted_paths.contains(&path.id)
                    {
                        attempted_paths.push(path.id.clone());
                    }
                    push_proxy_endpoint_stream_attempt(
                        &mut attempts,
                        planned_attempts[next_attempt].clone(),
                        resolver.clone(),
                        iface.cloned(),
                        generation_status.clone(),
                        #[cfg(target_os = "linux")]
                        so_mark,
                    );
                    next_attempt += 1;
                    next_hedge = tokio::time::Instant::now()
                        + PROXY_ENDPOINT_TCP_HEDGE_DELAY;
                }
            }
        }
        Err(ProxyEndpointConnectError {
            local_failure,
            kind: last_error_kind.unwrap_or(std::io::ErrorKind::NetworkUnreachable),
            message: format!(
                "bounded proxy endpoint TCP attempts exhausted: {}",
                errors.join("; ")
            ),
            candidate_paths,
            attempted_paths,
            rejected: rejected_paths,
        }
        .into_io_error())
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<AnyOutboundDatagram> {
        let pool_context = self.connection_pool_context(iface).await;
        self.connect_datagram_with_pool_context(
            resolver,
            src,
            destination,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
            pool_context,
        )
        .await
        .map(|(datagram, _)| datagram)
    }

    async fn connect_datagram_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyOutboundDatagram, NetworkPoolContext)> {
        let observed_destination = destination.clone();
        let (socket, pool_context) = self
            .connect_proxy_endpoint_udp_socket(
                &resolver,
                src,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
                UdpSocketConnectOptions {
                    udp_recv_buffer_size: None,
                    pool_context,
                },
            )
            .await?;
        let datagram = OutboundDatagramImpl::new(socket, resolver);
        let datagram = ChainedDatagramWrapper::new_with_network_path_id(
            datagram,
            pool_context.path_id.clone(),
        );
        let datagram = observe_proxy_endpoint_datagram(
            Box::new(datagram),
            &pool_context,
            &observed_destination,
        );
        Ok((datagram, pool_context))
    }

    #[cfg(feature = "hysteria")]
    async fn connect_datagram_with_recv_buffer_size_and_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        options: UdpSocketConnectOptions,
    ) -> std::io::Result<(AnyOutboundDatagram, NetworkPoolContext)> {
        let observed_destination = destination.clone();
        let (socket, pool_context) = self
            .connect_proxy_endpoint_udp_socket(
                &resolver,
                src,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
                options,
            )
            .await?;
        let datagram = OutboundDatagramImpl::new(socket, resolver);
        let datagram = ChainedDatagramWrapper::new_with_network_path_id(
            datagram,
            pool_context.path_id.clone(),
        );
        let datagram = observe_proxy_endpoint_datagram(
            Box::new(datagram),
            &pool_context,
            &observed_destination,
        );
        Ok((datagram, pool_context))
    }

    #[cfg(feature = "hysteria")]
    async fn connect_quinn_udp_socket_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        pool_context: NetworkPoolContext,
    ) -> std::io::Result<Option<(Arc<dyn quinn::AsyncUdpSocket>, NetworkPoolContext)>>
    {
        self.connect_quinn_udp_socket_with_recv_buffer_size_and_pool_context(
            resolver,
            src,
            destination,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
            UdpSocketConnectOptions {
                udp_recv_buffer_size: None,
                pool_context,
            },
        )
        .await
    }

    #[cfg(feature = "hysteria")]
    async fn connect_quinn_udp_socket_with_recv_buffer_size_and_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        options: UdpSocketConnectOptions,
    ) -> std::io::Result<Option<(Arc<dyn quinn::AsyncUdpSocket>, NetworkPoolContext)>>
    {
        use quinn::Runtime;

        let observed_destination = destination.clone();
        let (socket, pool_context) = self
            .connect_proxy_endpoint_udp_socket(
                &resolver,
                src,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
                options,
            )
            .await?;
        let socket = socket.into_std()?;
        let socket = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        let socket = observe_proxy_endpoint_quinn_socket(
            socket,
            &pool_context,
            &observed_destination,
        );
        Ok(Some((socket, pool_context)))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use futures::{FutureExt, SinkExt, StreamExt, stream::FuturesUnordered};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        sync::mpsc,
    };

    #[cfg(feature = "hysteria")]
    use super::observe_proxy_target_datagram;
    use super::{
        DIRECT_TCP_HEDGE_DELAY, DIRECT_TCP_PARALLEL_LIMIT, DialDnsError,
        DirectConnector, DirectStreamAttempt, DirectStreamAttemptOutcome,
        LocalDialFailure, NetworkPathSource, NetworkPoolContext,
        ProxyEndpointConnectError, RemoteConnector, build_proxy_endpoint_attempts,
        has_local_resource_error, observe_proxy_endpoint_datagram,
        observe_proxy_endpoint_stream, push_direct_stream_attempt,
        push_proxy_endpoint_stream_attempt,
        requires_proxy_endpoint_generation_check, run_direct_stream_attempts,
    };
    use crate::app::dns::MockClashResolver;
    use crate::{
        app::net::OutboundInterface,
        app::runtime_state::Lifecycle,
        app::{
            flow::{
                AddressFamily, InterfaceId, InterfaceKind, NetworkIntentSnapshot,
                NetworkPath, NetworkPathId,
            },
            network::{
                BindingStatus, DefaultRouteEvidence, NetworkSnapshot, NetworkStatus,
                PathCandidateObservation,
            },
        },
        proxy::{
            AnyOutboundDatagram, datagram::UdpPacket,
            direct::datagram::OutboundDatagramImpl,
        },
        session::SocksAddr,
    };

    #[cfg(feature = "hysteria")]
    #[test]
    fn hysteria2_receive_buffer_recommendation_is_linux_multi_connection_only() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(super::recommended_hysteria2_udp_recv_buffer_size(1), None);
            assert_eq!(
                super::recommended_hysteria2_udp_recv_buffer_size(2),
                Some(1024 * 1024)
            );
            assert_eq!(
                super::recommended_hysteria2_udp_recv_buffer_size(3),
                Some(1024 * 1024)
            );
            assert_eq!(
                super::recommended_hysteria2_udp_recv_buffer_size(4),
                Some(1024 * 1024)
            );
            assert_eq!(
                super::recommended_hysteria2_udp_recv_buffer_size(8),
                Some(1024 * 1024)
            );
        }

        #[cfg(not(target_os = "linux"))]
        assert_eq!(super::recommended_hysteria2_udp_recv_buffer_size(2), None);
    }

    #[tokio::test]
    async fn hysteria_udp_receive_buffer_is_set_and_read_back() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let effective =
            super::set_udp_socket_receive_buffer_size(&socket, 1024 * 1024).unwrap();
        let observed = socket2::SockRef::from(&socket).recv_buffer_size().unwrap();

        assert_eq!(effective, observed);
        assert!(effective > 0);
    }

    #[cfg(feature = "hysteria")]
    async fn send_quinn_datagram(
        socket: &Arc<dyn quinn::AsyncUdpSocket>,
        transmit: &quinn::udp::Transmit<'_>,
    ) -> std::io::Result<()> {
        let mut poller = socket.clone().create_io_poller();
        loop {
            match socket.try_send(transmit) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn global_ipv6_filter_keeps_ipv4_and_rejects_ipv6_only_endpoints() {
        let addresses = vec![
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ];
        let filtered = DirectConnector::enforce_global_ipv6(
            "proxy.example",
            addresses.clone(),
            false,
        )
        .unwrap();
        assert_eq!(filtered, vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            DirectConnector::enforce_global_ipv6(
                "2001:db8::10",
                vec!["2001:db8::10".parse().unwrap()],
                false,
            )
            .unwrap_err()
            .to_string(),
            "IPv6 is disabled and address `2001:db8::10` has no IPv4 endpoint"
        );
        assert_eq!(
            DirectConnector::enforce_global_ipv6("proxy.example", addresses, true)
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn ipv6_disabled_blocks_tcp_socket_attempts_before_dial() {
        let endpoint: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut direct_resolver = MockClashResolver::new();
        direct_resolver.expect_ipv6().return_const(false);
        let mut direct_attempts = FuturesUnordered::new();
        push_direct_stream_attempt(
            &mut direct_attempts,
            DirectStreamAttempt {
                endpoint,
                path: None,
            },
            Arc::new(direct_resolver),
            None,
            #[cfg(target_os = "linux")]
            None,
        );
        let (_, direct_result) = direct_attempts.next().await.unwrap();
        assert!(
            direct_result
                .unwrap_err()
                .to_string()
                .contains("IPv6 is disabled")
        );

        let mut proxy_resolver = MockClashResolver::new();
        proxy_resolver.expect_ipv6().return_const(false);
        let mut proxy_attempts = FuturesUnordered::new();
        push_proxy_endpoint_stream_attempt(
            &mut proxy_attempts,
            DirectStreamAttempt {
                endpoint,
                path: None,
            },
            Arc::new(proxy_resolver),
            None,
            None,
            #[cfg(target_os = "linux")]
            None,
        );
        let (_, proxy_result) = proxy_attempts.next().await.unwrap();
        assert!(
            proxy_result
                .unwrap_err()
                .to_string()
                .contains("IPv6 is disabled")
        );
    }

    struct FutureDropGuard(Arc<AtomicBool>);

    impl Drop for FutureDropGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct PendingResolveAllResolver {
        cancelled: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl crate::app::dns::ClashResolver for PendingResolveAllResolver {
        async fn resolve(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<IpAddr>> {
            Ok(None)
        }

        async fn resolve_all(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Vec<IpAddr>> {
            let _guard = FutureDropGuard(self.cancelled.clone());
            std::future::pending().await
        }

        async fn resolve_v4(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<std::net::Ipv4Addr>> {
            Ok(None)
        }

        async fn resolve_v6(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<std::net::Ipv6Addr>> {
            Ok(None)
        }

        async fn cached_for(&self, _ip: IpAddr) -> Option<String> {
            None
        }

        async fn exchange(
            &self,
            _message: &hickory_proto::op::Message,
        ) -> anyhow::Result<hickory_proto::op::Message> {
            anyhow::bail!("DNS exchange is unused in this test")
        }

        async fn reverse_lookup(&self, _ip: IpAddr) -> Option<String> {
            None
        }

        async fn is_fake_ip(&self, _ip: IpAddr) -> bool {
            false
        }

        async fn fake_ip_for_host(&self, _host: &str) -> Option<IpAddr> {
            None
        }

        fn fake_ip_enabled(&self) -> bool {
            false
        }

        fn ipv6(&self) -> bool {
            false
        }

        fn set_ipv6(&self, _enable: bool) {}

        fn kind(&self) -> crate::app::dns::ResolverKind {
            crate::app::dns::ResolverKind::Clash
        }
    }

    fn s04by_observed_status() -> Arc<tokio::sync::RwLock<NetworkStatus>> {
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot {
            path_candidates: vec![candidate(
                "test-nic",
                7,
                Ipv4Addr::new(192, 0, 2, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            )],
            ..Default::default()
        });
        Arc::new(tokio::sync::RwLock::new(status))
    }

    #[test]
    fn s04by_udp_epoch_guard_exempts_only_unpinned_local_or_group_routes() {
        let remote = "198.51.100.23:53".parse().unwrap();
        let localhost = "127.0.0.1:53".parse().unwrap();
        assert!(super::requires_proxy_udp_generation_check(
            Some(remote),
            None
        ));
        assert!(super::requires_proxy_udp_generation_check(None, None));
        assert!(!super::requires_proxy_udp_generation_check(
            Some(localhost),
            None
        ));
        assert!(super::requires_proxy_udp_generation_check(
            Some(localhost),
            Some(&outbound_interface("lo0", 1))
        ));
    }

    #[tokio::test]
    async fn s04by_udp_inflight_epoch_switch_rejects_and_releases_real_socket() {
        let status = s04by_observed_status();
        let planned = status.read().await.shadow_path_snapshot().unwrap().0;
        super::ensure_proxy_udp_generation(&status, planned)
            .await
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = socket.local_addr().unwrap();
        let mut write = status.write().await;
        let reading = status.clone();
        let dial = tokio::spawn(async move {
            // Real socket has already been created; publication waits for the
            // same status read lock used by the runtime's generation guard.
            super::ensure_proxy_udp_generation(&reading, planned).await?;
            Ok::<_, std::io::Error>(socket)
        });
        tokio::task::yield_now().await;
        write.observed(&NetworkSnapshot {
            path_candidates: vec![candidate(
                "switched-nic",
                9,
                Ipv4Addr::new(198, 51, 100, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            )],
            ..Default::default()
        });
        let updated = write.shadow_path_snapshot().unwrap().0;
        assert_ne!(planned, updated);
        drop(write);
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), dial)
            .await
            .unwrap()
            .unwrap()
            .expect_err("stale UDP socket cannot be delivered");
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        let rebinding =
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if let Ok(socket) = UdpSocket::bind(bound).await {
                        break socket;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("stale socket must be closed by failed publication");
        assert_eq!(rebinding.local_addr().unwrap(), bound);
        super::ensure_proxy_udp_generation(&status, updated)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn s04by_direct_udp_rejects_pre_dial_stale_context_before_system_fallback()
    {
        let status = s04by_observed_status();
        let stale_generation = status.read().await.shadow_path_snapshot().unwrap().0;
        {
            let mut status = status.write().await;
            status.observed(&NetworkSnapshot {
                path_candidates: vec![candidate(
                    "new-nic",
                    13,
                    Ipv4Addr::new(203, 0, 113, 10),
                    DefaultRouteEvidence::PrimaryDefaultRoute,
                    BindingStatus::Verified,
                )],
                ..Default::default()
            });
        }
        let source = NetworkPathSource::default();
        source.attach(status).await;
        let connector = DirectConnector::with_path_source(source);
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        let result = connector
            .connect_datagram_with_pool_context(
                Arc::new(resolver),
                None,
                SocksAddr::Ip("198.51.100.53:53".parse().unwrap()),
                None,
                #[cfg(target_os = "linux")]
                None,
                NetworkPoolContext::for_generation(Some(stale_generation)),
            )
            .await;
        let Err(err) = result else {
            panic!("pre-dial stale epoch must not fall back to system route");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[tokio::test]
    async fn s04by_unpinned_loopback_udp_survives_unrelated_network_epoch() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let status = s04by_observed_status();
        let stale = status.read().await.shadow_path_snapshot().unwrap().0;
        {
            let mut write = status.write().await;
            write.observed(&NetworkSnapshot {
                path_candidates: vec![candidate(
                    "changed-external-nic",
                    14,
                    Ipv4Addr::new(203, 0, 113, 11),
                    DefaultRouteEvidence::PrimaryDefaultRoute,
                    BindingStatus::Verified,
                )],
                ..Default::default()
            });
        }
        let source = NetworkPathSource::default();
        source.attach(status).await;
        let connector = DirectConnector::with_path_source(source);
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        let (mut datagram, observed_context) = connector
            .connect_datagram_with_pool_context(
                Arc::new(resolver),
                None,
                SocksAddr::Ip(address),
                None,
                #[cfg(target_os = "linux")]
                None,
                NetworkPoolContext::for_generation(Some(stale)),
            )
            .await
            .expect("unpinned loopback UDP must not depend on external NIC epoch");
        assert_eq!(observed_context.path_id, None);
        datagram
            .send(UdpPacket {
                data: b"loopback survives".to_vec(),
                dst_addr: SocksAddr::Ip(address),
                ..Default::default()
            })
            .await
            .unwrap();
        let mut data = [0u8; 64];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            listener.recv_from(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&data[..len], b"loopback survives");
    }

    #[test]
    fn proxy_endpoint_generation_guard_only_exempts_unpinned_loopback() {
        let loopback = DirectStreamAttempt {
            endpoint: "127.0.0.1:443".parse().unwrap(),
            path: None,
        };
        assert!(!requires_proxy_endpoint_generation_check(&loopback, None));
        assert!(requires_proxy_endpoint_generation_check(
            &loopback,
            Some(&outbound_interface("wifi0", 4)),
        ));

        let remote = DirectStreamAttempt {
            endpoint: "198.51.100.8:443".parse().unwrap(),
            path: None,
        };
        assert!(requires_proxy_endpoint_generation_check(&remote, None));

        let pinned = DirectStreamAttempt {
            endpoint: loopback.endpoint,
            path: Some(observed_path("wifi0", 4, "127.0.0.1".parse().unwrap(), 7)),
        };
        assert!(requires_proxy_endpoint_generation_check(&pinned, None));
    }

    #[tokio::test]
    async fn unpinned_loopback_proxy_endpoint_ignores_unrelated_network_update() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        let status = Arc::new(tokio::sync::RwLock::new(status));

        let mut attempts = FuturesUnordered::new();
        push_proxy_endpoint_stream_attempt(
            &mut attempts,
            DirectStreamAttempt {
                endpoint,
                path: None,
            },
            Arc::new(crate::app::dns::SystemResolver::new(true).unwrap()),
            None,
            // Deliberately stale: the unpinned loopback dial must not
            // depend on the OS outbound network snapshot.
            Some((u64::MAX, status)),
            #[cfg(target_os = "linux")]
            None,
        );
        let (attempt, result) = attempts.next().await.unwrap();
        assert_eq!(attempt.endpoint, endpoint);
        let client =
            result.expect("loopback TCP must survive unrelated route changes");
        let (server, _) = listener.accept().await.unwrap();
        drop(client);
        drop(server);
    }

    #[derive(Debug)]
    struct S04boNestedProxy {
        reported_paths: Vec<NetworkPathId>,
    }

    #[async_trait::async_trait]
    impl crate::proxy::DialWithConnector for S04boNestedProxy {}

    #[async_trait::async_trait]
    impl crate::proxy::OutboundHandler for S04boNestedProxy {
        fn name(&self) -> &str {
            "s04bo-nested"
        }
        fn proto(&self) -> crate::proxy::OutboundType {
            crate::proxy::OutboundType::Socks5
        }
        async fn connect_stream(
            &self,
            sess: &crate::session::Session,
            resolver: crate::app::dns::ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedStream> {
            self.connect_stream_with_connector(
                sess,
                resolver,
                &DirectConnector::new(),
            )
            .await
        }
        async fn connect_datagram(
            &self,
            sess: &crate::session::Session,
            resolver: crate::app::dns::ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedDatagram> {
            self.connect_datagram_with_connector(
                sess,
                resolver,
                &DirectConnector::new(),
            )
            .await
        }
        async fn connect_stream_with_connector(
            &self,
            _: &crate::session::Session,
            _: crate::app::dns::ThreadSafeDNSResolver,
            _: &dyn RemoteConnector,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedStream> {
            let (stream, _peer) = tokio::io::duplex(64);
            Ok(Box::new(
                crate::app::dispatcher::ChainedStreamWrapper::new_with_network_path_ids(
                    stream, self.reported_paths.clone(),
                ),
            ))
        }
        async fn connect_datagram_with_connector(
            &self,
            _: &crate::session::Session,
            resolver: crate::app::dns::ThreadSafeDNSResolver,
            _: &dyn RemoteConnector,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedDatagram> {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let udp = OutboundDatagramImpl::new(socket, resolver);
            Ok(Box::new(
                crate::app::dispatcher::ChainedDatagramWrapper::new_with_network_path_ids(
                    udp, self.reported_paths.clone(),
                ),
            ))
        }
    }

    #[tokio::test]
    async fn s04bo_proxy_connector_context_uses_completed_tcp_udp_paths_only() {
        let planned =
            observed_path("planned0", 7, "192.0.2.10".parse().unwrap(), 41).id;
        let physical =
            observed_path("actual0", 8, "198.51.100.10".parse().unwrap(), 42).id;
        let direct = DirectConnector::new();
        assert!(direct.supports_generation_only_local_route_pooling());
        assert!(
            direct
                .connection_pool_context(None)
                .await
                .direct_local_route_pooling_supported
        );
        for paths in [vec![], vec![physical.clone()]] {
            let connector = super::ProxyConnector::new(
                Arc::new(S04boNestedProxy {
                    reported_paths: paths.clone(),
                }),
                Box::new(DirectConnector::new()),
            );
            assert!(
                !connector.supports_generation_only_local_route_pooling(),
                "proxy chains must not inherit direct loopback pooling"
            );
            assert!(
                !connector
                    .connection_pool_context(None)
                    .await
                    .direct_local_route_pooling_supported
            );
            let context = NetworkPoolContext {
                path_id: Some(planned.clone()),
                network_generation: Some(planned.network_generation),
                ..Default::default()
            };
            let resolver = Arc::new(MockClashResolver::new());
            let (_, tcp_context) = connector
                .connect_stream_with_pool_context(
                    resolver.clone(),
                    "192.0.2.53",
                    53,
                    None,
                    #[cfg(target_os = "linux")]
                    None,
                    context.clone(),
                )
                .await
                .unwrap();
            #[cfg(feature = "hysteria")]
            let connector = {
                let owned = connector.clone_for_port_hopping().unwrap();
                assert!(!owned.supports_generation_only_local_route_pooling());
                drop(connector);
                owned
            };
            let (_, udp_context) = connector
                .connect_datagram_with_pool_context(
                    resolver,
                    None,
                    SocksAddr::Ip("192.0.2.53:53".parse().unwrap()),
                    None,
                    #[cfg(target_os = "linux")]
                    None,
                    context,
                )
                .await
                .unwrap();
            for actual in [tcp_context, udp_context] {
                assert_eq!(actual.path_id, paths.first().cloned());
                assert_eq!(
                    actual.network_generation,
                    paths.first().map(|path| path.network_generation),
                );
                assert_ne!(
                    actual.path_id,
                    Some(planned.clone()),
                    "pre-dial plan must never masquerade as completed socket evidence"
                );
                assert!(
                    !actual.direct_local_route_pooling_supported,
                    "completed proxy chain must not be marked as a direct loopback socket"
                );
            }
        }
    }

    #[derive(Debug)]
    struct S04bpUnawareConnector;

    #[async_trait::async_trait]
    impl RemoteConnector for S04bpUnawareConnector {
        async fn connect_stream(
            &self,
            _: crate::app::dns::ThreadSafeDNSResolver,
            _: &str,
            _: u16,
            _: Option<&crate::app::net::OutboundInterface>,
            #[cfg(target_os = "linux")] _: Option<u32>,
        ) -> std::io::Result<crate::proxy::AnyStream> {
            let (stream, _peer) = tokio::io::duplex(64);
            Ok(Box::new(stream))
        }

        async fn connect_datagram(
            &self,
            resolver: crate::app::dns::ThreadSafeDNSResolver,
            _: Option<SocketAddr>,
            _: SocksAddr,
            _: Option<&crate::app::net::OutboundInterface>,
            #[cfg(target_os = "linux")] _: Option<u32>,
        ) -> std::io::Result<AnyOutboundDatagram> {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Box::new(OutboundDatagramImpl::new(socket, resolver)))
        }
    }

    #[tokio::test]
    async fn s04bp_unaware_connector_never_relabels_a_planned_path_as_connected() {
        let plan =
            observed_path("planned0", 7, "192.0.2.10".parse().unwrap(), 31).id;
        let candidate = NetworkPoolContext {
            network_generation: Some(31),
            path_id: Some(plan),
            ..Default::default()
        };
        let connector = S04bpUnawareConnector;
        assert!(!connector.supports_generation_only_local_route_pooling());
        let resolver = Arc::new(MockClashResolver::new());
        let (_, tcp) = connector
            .connect_stream_with_pool_context(
                resolver.clone(),
                "192.0.2.53",
                53,
                None,
                #[cfg(target_os = "linux")]
                None,
                candidate.clone(),
            )
            .await
            .unwrap();
        let (_, udp) = connector
            .connect_datagram_with_pool_context(
                resolver,
                None,
                SocksAddr::Ip("192.0.2.53:53".parse().unwrap()),
                None,
                #[cfg(target_os = "linux")]
                None,
                candidate,
            )
            .await
            .unwrap();
        for context in [tcp, udp] {
            assert!(
                context.path_id.is_none(),
                "default connectors must not forward planned path evidence"
            );
            assert_eq!(
                context.network_generation,
                Some(31),
                "generation-only compatibility remains supported"
            );
        }
    }

    #[test]
    fn s04bp_pool_eligibility_rejects_mismatched_reported_path_generation() {
        let path =
            observed_path("physical0", 9, "192.0.2.10".parse().unwrap(), 7).id;
        let requested = NetworkPoolContext::for_generation(Some(8));
        let connected = NetworkPoolContext {
            network_generation: Some(8),
            path_id: Some(path.clone()),
            ..Default::default()
        };
        assert!(!requested.permits(Some(8), Some(&path)));
        let err = requested.verify_reused_path(&connected).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        let same = NetworkPoolContext::for_generation(Some(7));
        let actual = NetworkPoolContext {
            network_generation: Some(7),
            path_id: Some(path),
            ..Default::default()
        };
        same.verify_reused_path(&actual).unwrap();
    }

    #[test]
    fn pool_context_keeps_unaffected_path_eligible_within_generation() {
        let path_a = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 7,
        };
        let path_b = NetworkPathId {
            interface: InterfaceId {
                name: "eth0".to_owned(),
                index: 5,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("198.51.100.10".parse().unwrap()),
            network_generation: 7,
        };
        let context = NetworkPoolContext {
            network_generation: Some(7),
            path_id: None,
            eligible_path_ids: Some([path_b.clone()].into_iter().collect()),
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: None,
        };

        assert!(!context.permits(Some(7), Some(&path_a)));
        assert!(context.permits(Some(7), Some(&path_b)));
        assert!(!context.permits(Some(6), Some(&path_b)));
    }

    #[tokio::test]
    async fn proxy_endpoint_response_reports_the_bound_path() {
        let mut status = NetworkStatus::default();
        status.lifecycle(Lifecycle::Running, "test");
        let (tx, mut events) = mpsc::channel(1);
        let reporter = status.traffic_reporter(tx);
        let source = NetworkPathSource::default();
        source.attach_traffic_reporter(reporter).await;

        let path_id = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 0,
        };
        let endpoint: SocketAddr = "198.51.100.8:443".parse().unwrap();
        let (client, mut peer) = tokio::io::duplex(64);
        let mut observed = observe_proxy_endpoint_stream(
            Box::new(client),
            &source,
            path_id.clone(),
            endpoint,
        )
        .await;

        peer.write_all(b"proxy handshake response").await.unwrap();
        let mut response = vec![0; b"proxy handshake response".len()];
        observed.read_exact(&mut response).await.unwrap();
        status.record_traffic(events.recv().await.unwrap());

        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["trafficEvidence"][0]["kind"], "proxyEndpointTcp");
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["pathHealth"][0]["path"]["interface"]["name"], "wifi0");
        assert_eq!(value["destinationPathHealth"][0]["family"], "ipv4");
        let destination_id = value["destinationPathHealth"][0]["destinationId"]
            .as_str()
            .unwrap();
        assert!(!destination_id.contains("198.51.100.8"));
    }

    #[tokio::test]
    async fn proxy_endpoint_udp_response_reports_the_bound_path() {
        let mut status = NetworkStatus::default();
        status.lifecycle(Lifecycle::Running, "test");
        let (tx, mut events) = mpsc::channel(1);
        let reporter = status.traffic_reporter(tx);
        let source = NetworkPathSource::default();
        source.attach_traffic_reporter(reporter).await;
        let path_id = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some(Ipv4Addr::LOCALHOST.into()),
            network_generation: 0,
        };
        let endpoint_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = endpoint_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 32];
            if let Ok((length, peer)) = endpoint_socket.recv_from(&mut buffer).await
            {
                let _ = endpoint_socket.send_to(&buffer[..length], peer).await;
            }
        });
        let context = NetworkPoolContext {
            network_generation: Some(0),
            path_id: Some(path_id),
            eligible_path_ids: None,
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: source.traffic_reporter().await,
        };

        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let datagram: AnyOutboundDatagram = Box::new(OutboundDatagramImpl::new(
            local,
            Arc::new(MockClashResolver::new()),
        ));
        let mut observed = observe_proxy_endpoint_datagram(
            datagram,
            &context,
            &SocksAddr::Ip(endpoint),
        );
        observed
            .send(UdpPacket {
                data: b"quic handshake".to_vec(),
                dst_addr: SocksAddr::Ip(endpoint),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), observed.next())
                .await
                .unwrap()
                .unwrap()
                .data,
            b"quic handshake"
        );
        status.record_traffic(events.recv().await.unwrap());
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["trafficEvidence"][0]["kind"], "proxyEndpointUdp");
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["pathHealth"][0]["path"]["interface"]["name"], "wifi0");
        assert_eq!(value["destinationPathHealth"][0]["family"], "ipv4");
    }

    #[cfg(feature = "hysteria")]
    #[tokio::test]
    async fn direct_connector_native_quinn_socket_round_trips_loopback() {
        use quinn::udp::Transmit;

        let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint_addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 64];
            if let Ok((length, peer)) = endpoint.recv_from(&mut buffer).await {
                let _ = endpoint.send_to(&buffer[..length], peer).await;
            }
        });

        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        let connector = DirectConnector::new();
        let (socket, connected) = connector
            .connect_quinn_udp_socket_with_pool_context(
                Arc::new(resolver),
                None,
                SocksAddr::Ip(endpoint_addr),
                None,
                #[cfg(target_os = "linux")]
                None,
                NetworkPoolContext::default(),
            )
            .await
            .unwrap()
            .expect("direct connector should opt into the native Quinn socket");

        assert_eq!(connected.path_id, None);
        assert!(connected.generation_only_local_route);
        assert!(connected.direct_local_route_pooling_supported);
        send_quinn_datagram(
            &socket,
            &Transmit {
                destination: endpoint_addr,
                ecn: None,
                contents: b"native-quinn-udp",
                segment_size: None,
                src_ip: None,
            },
        )
        .await
        .unwrap();

        let mut received = [0; 64];
        let mut meta = [quinn::udp::RecvMeta::default(); 1];
        let count = {
            let mut bufs = [std::io::IoSliceMut::new(&mut received)];
            tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    socket.poll_recv(cx, &mut bufs, &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap()
        };
        assert_eq!(count, 1);
        assert_eq!(&received[..meta[0].len], b"native-quinn-udp");
        let local = socket.local_addr().unwrap();
        assert_ne!(local.port(), 0);
    }

    #[cfg(feature = "hysteria")]
    #[tokio::test]
    async fn native_quinn_endpoint_response_reports_the_bound_path() {
        use quinn::{Runtime, TokioRuntime, udp::Transmit};

        let mut status = NetworkStatus::default();
        status.lifecycle(Lifecycle::Running, "test");
        let (tx, mut events) = mpsc::channel(1);
        let reporter = status.traffic_reporter(tx);
        let source = NetworkPathSource::default();
        source.attach_traffic_reporter(reporter).await;
        let path_id = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some(Ipv4Addr::LOCALHOST.into()),
            network_generation: 0,
        };
        let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint_addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 32];
            if let Ok((length, peer)) = endpoint.recv_from(&mut buffer).await {
                let _ = endpoint.send_to(&buffer[..length], peer).await;
            }
        });
        let context = NetworkPoolContext {
            network_generation: Some(0),
            path_id: Some(path_id),
            eligible_path_ids: None,
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: source.traffic_reporter().await,
        };
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let inner = TokioRuntime
            .wrap_udp_socket(local.into_std().unwrap())
            .unwrap();
        let socket = super::observe_proxy_endpoint_quinn_socket(
            inner,
            &context,
            &SocksAddr::Ip(endpoint_addr),
        );
        // An unconnected UDP socket can also receive from another port.
        // Deliver that packet to Quinn without marking the endpoint healthy.
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        other
            .send_to(b"unrelated", socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut received = [0; 64];
        let mut meta = [quinn::udp::RecvMeta::default(); 1];
        let mut bufs = [std::io::IoSliceMut::new(&mut received)];
        let count = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(&received[..meta[0].len], b"unrelated");
        assert!(
            matches!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "unrelated datagram consumed the target response proof"
        );

        send_quinn_datagram(
            &socket,
            &Transmit {
                destination: endpoint_addr,
                ecn: None,
                contents: b"quinn-proxy-handshake",
                segment_size: None,
                src_ip: None,
            },
        )
        .await
        .unwrap();

        let mut received = [0; 64];
        let mut meta = [quinn::udp::RecvMeta::default(); 1];
        let count = {
            let mut bufs = [std::io::IoSliceMut::new(&mut received)];
            tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    socket.poll_recv(cx, &mut bufs, &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap()
        };
        assert_eq!(count, 1);
        assert_eq!(&received[..meta[0].len], b"quinn-proxy-handshake");

        status.record_traffic(events.try_recv().expect("target response proof"));
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["trafficEvidence"][0]["kind"], "proxyEndpointUdp");
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["pathHealth"][0]["path"]["interface"]["name"], "wifi0");
        assert_eq!(value["destinationPathHealth"][0]["family"], "ipv4");
    }

    #[cfg(feature = "hysteria")]
    #[tokio::test]
    async fn proxy_target_udp_response_reports_the_bound_path() {
        let mut status = NetworkStatus::default();
        status.lifecycle(Lifecycle::Running, "test");
        let (tx, mut events) = mpsc::channel(1);
        let reporter = status.traffic_reporter(tx);
        let source = NetworkPathSource::default();
        source.attach_traffic_reporter(reporter).await;
        let path_id = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some(Ipv4Addr::LOCALHOST.into()),
            network_generation: 0,
        };
        let endpoint_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = endpoint_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 32];
            if let Ok((length, peer)) = endpoint_socket.recv_from(&mut buffer).await
            {
                let _ = endpoint_socket.send_to(&buffer[..length], peer).await;
            }
        });
        let context = NetworkPoolContext {
            network_generation: Some(0),
            path_id: Some(path_id),
            eligible_path_ids: None,
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: source.traffic_reporter().await,
        };
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let datagram: AnyOutboundDatagram = Box::new(OutboundDatagramImpl::new(
            local,
            Arc::new(MockClashResolver::new()),
        ));
        let mut observed = observe_proxy_target_datagram(datagram, &context);
        observed
            .send(UdpPacket {
                data: b"target request".to_vec(),
                dst_addr: SocksAddr::Ip(target),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), observed.next())
                .await
                .unwrap()
                .unwrap()
                .data,
            b"target request"
        );
        status.record_traffic(events.recv().await.unwrap());
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["trafficEvidence"][0]["kind"], "proxyUdp");
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["pathHealth"][0]["path"]["interface"]["name"], "wifi0");
        assert_eq!(value["destinationPathHealth"][0]["family"], "ipv4");
    }

    #[cfg(feature = "hysteria")]
    #[tokio::test]
    async fn hysteria_loopback_endpoint_keeps_generation_without_physical_path() {
        let mut status = NetworkStatus::default();
        status.observed(&NetworkSnapshot {
            path_candidates: vec![candidate(
                "eth0",
                5,
                Ipv4Addr::new(192, 0, 2, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            )],
            ..Default::default()
        });
        let status = Arc::new(tokio::sync::RwLock::new(status));
        let source = NetworkPathSource::default();
        source.attach(status).await;
        let connector = DirectConnector::with_path_source(source);
        let planned = connector.connection_pool_context(None).await;
        assert!(planned.eligible_path_ids.is_some());

        let endpoint = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = endpoint.local_addr().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        let (_, connected) = connector
            .connect_datagram_with_pool_context(
                Arc::new(resolver),
                None,
                SocksAddr::Ip(destination),
                None,
                #[cfg(target_os = "linux")]
                None,
                planned.clone(),
            )
            .await
            .unwrap();

        assert_eq!(connected.path_id, None);
        assert_eq!(connected.network_generation, planned.network_generation);
        assert!(connected.generation_only_local_route);
    }

    fn candidate(
        name: &str,
        index: u32,
        address: Ipv4Addr,
        route: DefaultRouteEvidence,
        binding: BindingStatus,
    ) -> PathCandidateObservation {
        PathCandidateObservation {
            interface: InterfaceId {
                name: name.to_owned(),
                index,
            },
            interface_kind: InterfaceKind::Unknown,
            family: AddressFamily::Ipv4,
            source_address: address.into(),
            scope_id: None,
            gateway: None,
            default_route: route,
            binding,
            binding_error: None,
        }
    }

    fn observed_path(
        name: &str,
        index: u32,
        source_address: IpAddr,
        network_generation: u64,
    ) -> NetworkPath {
        let family = AddressFamily::from(source_address);
        NetworkPath {
            id: NetworkPathId {
                interface: InterfaceId {
                    name: name.to_owned(),
                    index,
                },
                family,
                source_address: Some(source_address),
                network_generation,
            },
            interface_kind: InterfaceKind::Unknown,
            source_address: Some(source_address),
            scope_id: None,
            gateway: None,
        }
    }

    #[test]
    fn local_domain_plan_separates_addresses_and_preserves_required_paths() {
        let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        let remote: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.2]:443".parse().unwrap();
        let path = observed_path("wan", 4, "192.0.2.2".parse().unwrap(), 7);
        let mut selection = super::DirectPathSelection {
            ipv4: Some(path.clone()),
            ipv6: Some(observed_path("wan", 4, "2001:db8::2".parse().unwrap(), 7)),
            ..Default::default()
        };
        let mixed =
            super::build_direct_stream_attempts(&[v6, remote, v4], &selection, None);
        assert_eq!(mixed.len(), 3);
        assert_eq!(mixed[0].endpoint, v6);
        assert!(mixed[0].path.is_none());
        assert_eq!(mixed[1].endpoint, remote);
        assert_eq!(mixed[1].path.as_ref().unwrap().id, path.id);
        assert_eq!(mixed[2].endpoint, v4);
        assert!(mixed[2].path.is_none());

        let local = super::build_direct_stream_attempts(&[mapped], &selection, None);
        assert_eq!(local.len(), 1);
        assert!(local[0].path.is_none());
        let normal =
            super::build_direct_stream_attempts(&[remote], &selection, None);
        assert_eq!(normal.len(), 2);
        assert!(normal[0].path.is_some());
        assert!(normal[1].path.is_none());
        let no_paths = super::build_direct_stream_attempts(
            &[remote, v6],
            &Default::default(),
            None,
        );
        assert_eq!(no_paths[0].endpoint, remote);

        let iface = outbound_interface("wan", 4);
        let pinned =
            super::build_direct_stream_attempts(&[v4], &selection, Some(&iface));
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].path.as_ref().unwrap().id, path.id);
        selection.required = true;
        let hard = super::build_direct_stream_attempts(&[v4, v6], &selection, None);
        assert_eq!(hard.len(), 2);
        assert!(hard.iter().all(|attempt| attempt.path.is_some()));
        selection.ipv6 = None;
        assert!(
            super::build_direct_stream_attempts(&[v6], &selection, None).is_empty()
        );
    }

    #[tokio::test]
    async fn local_domain_dials_system_route_with_three_physical_candidates() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_all()
            .once()
            .with(
                mockall::predicate::eq("loop.test"),
                mockall::predicate::eq(false),
            )
            .returning(|_, _| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        let selection = super::DirectPathSelection {
            ipv4_candidates: (1..=3)
                .map(|n| {
                    observed_path(
                        "__chimera_missing__",
                        n,
                        "192.0.2.241".parse().unwrap(),
                        7,
                    )
                })
                .collect(),
            ..Default::default()
        };
        let (mut stream, path) = DirectConnector::new()
            .connect_stream_with_path_selection_result(
                Arc::new(resolver),
                "loop.test",
                port,
                None,
                &selection,
                #[cfg(target_os = "linux")]
                None,
            )
            .await
            .expect(
                "an unpinned local endpoint must not consume physical path attempts",
            );
        assert!(path.is_none());
        let (mut peer, addr) = listener.accept().await.unwrap();
        assert!(addr.ip().is_loopback());
        stream.write_all(b"loop").await.unwrap();
        let mut received = [0u8; 4];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"loop");
    }

    #[test]
    fn proxy_endpoint_attempt_plan_is_bounded_and_covers_both_families() {
        let ipv4_endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let ipv6_endpoint: SocketAddr = "[2001:db8::20]:443".parse().unwrap();
        let wifi_v4 = observed_path("wifi0", 4, "192.0.2.10".parse().unwrap(), 7);
        let ethernet_v4 =
            observed_path("eth0", 5, "198.51.100.10".parse().unwrap(), 7);
        let wifi_v6 = observed_path("wifi0", 4, "2001:db8::10".parse().unwrap(), 7);

        let attempts = build_proxy_endpoint_attempts(
            &[
                (ipv4_endpoint, vec![wifi_v4.clone(), ethernet_v4.clone()]),
                (ipv6_endpoint, vec![wifi_v6.clone()]),
            ],
            false,
        );

        assert_eq!(attempts.len(), 3);
        assert_eq!(attempts[0].endpoint, ipv4_endpoint);
        assert_eq!(attempts[0].path.as_ref().unwrap().id, wifi_v4.id);
        assert_eq!(attempts[1].endpoint, ipv6_endpoint);
        assert_eq!(attempts[1].path.as_ref().unwrap().id, wifi_v6.id);
        assert_eq!(attempts[2].endpoint, ipv4_endpoint);
        assert_eq!(attempts[2].path.as_ref().unwrap().id, ethernet_v4.id);
        assert!(attempts.iter().all(|attempt| attempt.path.is_some()));
    }

    #[test]
    fn proxy_preference_attempt_plan_reserves_one_system_route_fallback() {
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let paths = vec![
            observed_path("wifi0", 4, "192.0.2.10".parse().unwrap(), 7),
            observed_path("eth0", 5, "198.51.100.10".parse().unwrap(), 7),
            observed_path("wifi1", 6, "203.0.113.10".parse().unwrap(), 7),
        ];

        let attempts = build_proxy_endpoint_attempts(&[(endpoint, paths)], true);

        assert_eq!(attempts.len(), 3);
        assert!(attempts[0].path.is_some());
        assert!(attempts[1].path.is_some());
        assert!(attempts[2].path.is_none());
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "macos")))]
    #[tokio::test]
    async fn proxy_endpoint_dial_uses_next_path_when_actual_source_mismatches() {
        #[cfg(target_os = "linux")]
        let loopback_name = "lo";
        #[cfg(target_os = "macos")]
        let loopback_name = "lo0";
        let iface = crate::app::net::get_interface_by_name(loopback_name)
            .expect("loopback interface should be discoverable");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("failed to bind local proxy endpoint");
        let endpoint = listener.local_addr().unwrap();

        let observations = vec![
            candidate(
                &iface.name,
                iface.index,
                Ipv4Addr::UNSPECIFIED,
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            ),
            candidate(
                &iface.name,
                iface.index,
                Ipv4Addr::LOCALHOST,
                DefaultRouteEvidence::OtherInterface,
                BindingStatus::Verified,
            ),
        ];
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot {
            path_candidates: observations.clone(),
            ..Default::default()
        });
        let generation = status
            .path_planning_snapshot()
            .expect("observed loopback candidates should be available")
            .0;
        let (planned_paths, selected, _) =
            DirectConnector::endpoint_paths_with_selection(
                Some(&iface),
                AddressFamily::Ipv4,
                &observations,
                generation,
                &NetworkIntentSnapshot::default(),
            )
            .expect("loopback candidates should compile into a path plan");
        let first_path = planned_paths
            .first()
            .expect("the preferred path should be present");
        let second_path = planned_paths
            .get(1)
            .expect("the fallback loopback path should be present");
        assert_eq!(selected.as_ref(), Some(&first_path.id));
        assert_eq!(
            first_path.source_address,
            Some(Ipv4Addr::UNSPECIFIED.into())
        );
        assert_eq!(second_path.source_address, Some(Ipv4Addr::LOCALHOST.into()));

        let source = NetworkPathSource::default();
        source
            .attach(Arc::new(tokio::sync::RwLock::new(status)))
            .await;
        let connector = DirectConnector::with_path_source(source);
        let pool_context = connector.connection_pool_context(Some(&iface)).await;
        assert!(
            pool_context
                .eligible_path_ids
                .as_ref()
                .is_some_and(|paths| paths.contains(&first_path.id)
                    && paths.contains(&second_path.id))
        );

        let resolver = Arc::new(MockClashResolver::new());
        let dial = async {
            #[cfg(target_os = "linux")]
            {
                connector
                    .connect_stream_with_pool_context(
                        resolver,
                        &endpoint.ip().to_string(),
                        endpoint.port(),
                        Some(&iface),
                        None,
                        pool_context,
                    )
                    .await
            }
            #[cfg(target_os = "macos")]
            {
                connector
                    .connect_stream_with_pool_context(
                        resolver,
                        &endpoint.ip().to_string(),
                        endpoint.port(),
                        Some(&iface),
                        pool_context,
                    )
                    .await
            }
        };
        let (stream, connected_context) =
            tokio::time::timeout(std::time::Duration::from_secs(8), dial)
                .await
                .expect("proxy endpoint path attempts exceeded the test deadline")
                .expect("fallback loopback path should connect");
        assert_eq!(
            connected_context.path_id.as_ref(),
            Some(&second_path.id),
            "the wildcard-source attempt must be discarded in favor of the concrete source"
        );

        // The rejected wildcard-source attempt has connected before its actual
        // local address is checked; accept it and the winning connection so
        // neither remains queued on the local listener.
        for _ in 0..2 {
            let (accepted, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                listener.accept(),
            )
            .await
            .expect("expected both local path attempts to reach the listener")
            .expect("failed to accept local path attempt");
            drop(accepted);
        }
        drop(stream);
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "macos")))]
    #[tokio::test]
    async fn proxy_endpoint_tcp_refusal_reports_attempted_path_ids() {
        #[cfg(target_os = "linux")]
        let loopback_name = "lo";
        #[cfg(target_os = "macos")]
        let loopback_name = "lo0";
        let iface = crate::app::net::get_interface_by_name(loopback_name)
            .expect("loopback interface should be discoverable");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("failed to reserve a local endpoint port");
        let endpoint = listener.local_addr().unwrap();
        drop(listener);

        let observations = vec![
            candidate(
                &iface.name,
                iface.index,
                Ipv4Addr::UNSPECIFIED,
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            ),
            candidate(
                &iface.name,
                iface.index,
                Ipv4Addr::LOCALHOST,
                DefaultRouteEvidence::OtherInterface,
                BindingStatus::Verified,
            ),
        ];
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot {
            path_candidates: observations,
            ..Default::default()
        });
        let source = NetworkPathSource::default();
        source
            .attach(Arc::new(tokio::sync::RwLock::new(status)))
            .await;
        let connector = DirectConnector::with_path_source(source);
        let pool_context = connector.connection_pool_context(Some(&iface)).await;
        let expected_paths = pool_context
            .eligible_path_ids
            .as_ref()
            .expect("observed loopback paths should be eligible")
            .clone();
        assert_eq!(expected_paths.len(), 2);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            connector.connect_stream_with_pool_context(
                Arc::new(MockClashResolver::new()),
                &endpoint.ip().to_string(),
                endpoint.port(),
                Some(&iface),
                #[cfg(target_os = "linux")]
                None,
                pool_context,
            ),
        )
        .await
        .expect("refused endpoint dial should stay within its local test deadline");
        let error = match result {
            Err(error) => error,
            Ok((_stream, _)) => {
                panic!("closed loopback port must reject every candidate")
            }
        };

        let details = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ProxyEndpointConnectError>())
            .expect("failed endpoint dial should retain structured path details");
        let candidate_paths = details
            .candidate_paths()
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        let attempted_paths = details
            .attempted_paths()
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(candidate_paths, expected_paths);
        assert_eq!(attempted_paths, expected_paths);
        assert_eq!(details.attempted_paths().len(), 2);
    }

    #[test]
    fn proxy_endpoint_failure_keeps_structured_path_details_in_io_error() {
        let path = observed_path("wifi0", 4, "192.0.2.10".parse().unwrap(), 7);
        let error = ProxyEndpointConnectError {
            local_failure: LocalDialFailure::None,
            kind: std::io::ErrorKind::NetworkUnreachable,
            message: "proxy endpoint paths exhausted".to_owned(),
            candidate_paths: vec![path.id.clone()],
            attempted_paths: vec![path.id.clone()],
            rejected: Vec::new(),
        }
        .into_io_error();

        let details = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ProxyEndpointConnectError>())
            .expect("typed proxy dial details should survive io::Error propagation");
        assert_eq!(error.kind(), std::io::ErrorKind::NetworkUnreachable);
        assert_eq!(details.candidate_paths(), std::slice::from_ref(&path.id));
        assert_eq!(details.attempted_paths(), std::slice::from_ref(&path.id));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_local_address_failure_survives_aggregation_without_claiming_exhaustion() {
        use std::io::{Error, ErrorKind};

        #[cfg(unix)]
        let address = Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        #[cfg(windows)]
        let address = Error::from_raw_os_error(10049);
        let mut local_failure = LocalDialFailure::default();
        local_failure.observe(&address);
        local_failure.observe(&ErrorKind::ConnectionRefused.into());

        let endpoint = ProxyEndpointConnectError::refusal_after_for_test(&address);
        assert_eq!(endpoint.kind(), ErrorKind::ConnectionRefused);
        let direct =
            Error::other(super::LocalDialError("DIRECT".into(), local_failure));
        for error in [endpoint, direct] {
            assert!(super::has_local_dial_error(&error));
            assert!(!has_local_resource_error(&error));
        }
        local_failure.observe(&ErrorKind::OutOfMemory.into());
        local_failure.observe(&address);
        assert_eq!(local_failure, LocalDialFailure::Resource);
        assert!(!super::has_local_dial_error(&Error::new(
            ErrorKind::AddrNotAvailable,
            "IPv6 is disabled",
        )));
    }

    #[test]
    fn local_limits_survive_a_later_path_timeout() {
        let error = ProxyEndpointConnectError {
            local_failure: LocalDialFailure::Resource,
            kind: std::io::ErrorKind::TimedOut,
            message: "private".to_owned(),
            candidate_paths: vec![],
            attempted_paths: vec![
                observed_path("wifi0", 4, "192.0.2.10".parse().unwrap(), 7).id,
            ],
            rejected: vec![],
        }
        .into_io_error();
        assert!(has_local_resource_error(&error));
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn direct_connector_exposes_the_current_network_generation() {
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot {
            path_candidates: vec![candidate(
                "wifi0",
                4,
                Ipv4Addr::new(192, 0, 2, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            )],
            ..Default::default()
        });
        let generation = status
            .path_planning_snapshot()
            .expect("test status should expose an observed generation")
            .0;
        let source = NetworkPathSource::default();
        source
            .attach(Arc::new(tokio::sync::RwLock::new(status)))
            .await;

        assert_eq!(
            DirectConnector::with_path_source(source)
                .network_generation()
                .await,
            Some(generation)
        );
    }

    fn outbound_interface(name: &str, index: u32) -> OutboundInterface {
        OutboundInterface {
            name: name.to_owned(),
            addr_v4: None,
            netmask_v4: None,
            broadcast_v4: None,
            addr_v6: None,
            netmask_v6: None,
            broadcast_v6: None,
            index,
            mac_addr: None,
        }
    }

    #[test]
    fn proxy_endpoint_selection_uses_default_and_explicit_interface_evidence() {
        let observations = [
            candidate(
                "wifi0",
                4,
                Ipv4Addr::new(192, 0, 2, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            ),
            candidate(
                "eth0",
                5,
                Ipv4Addr::new(198, 51, 100, 10),
                DefaultRouteEvidence::OtherInterface,
                BindingStatus::Verified,
            ),
        ];
        let intent = NetworkIntentSnapshot::default();

        let default = DirectConnector::endpoint_path(
            None,
            AddressFamily::Ipv4,
            &observations,
            9,
            &intent,
        )
        .unwrap()
        .expect("unique system default should be selected");
        assert_eq!(default.id.interface.name, "wifi0");
        assert_eq!(default.source_address, Some("192.0.2.10".parse().unwrap()));

        let required = DirectConnector::endpoint_path(
            Some(&outbound_interface("eth0", 5)),
            AddressFamily::Ipv4,
            &observations,
            9,
            &intent,
        )
        .unwrap()
        .expect("explicit interface should override default route preference");
        assert_eq!(required.id.interface.name, "eth0");
    }

    #[test]
    fn proxy_endpoint_selection_fails_closed_for_missing_required_path() {
        let observations = [candidate(
            "eth0",
            5,
            Ipv4Addr::new(198, 51, 100, 10),
            DefaultRouteEvidence::OtherInterface,
            BindingStatus::Failed,
        )];
        let intent = NetworkIntentSnapshot::default();
        let error = DirectConnector::endpoint_path(
            Some(&outbound_interface("eth0", 5)),
            AddressFamily::Ipv4,
            &observations,
            9,
            &intent,
        )
        .expect_err("a failed required bind candidate must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::NetworkUnreachable);
    }

    #[tokio::test]
    async fn direct_connector_tries_the_next_resolved_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_all()
            .withf(|host, enhanced| host == "proxy.test" && !enhanced)
            .once()
            .returning(|_, _| {
                Ok(vec![
                    "127.0.0.2".parse::<IpAddr>().unwrap(),
                    "127.0.0.1".parse::<IpAddr>().unwrap(),
                ])
            });

        let stream = DirectConnector::new()
            .connect_stream(
                Arc::new(resolver),
                "proxy.test",
                port,
                None,
                #[cfg(target_os = "linux")]
                None,
            )
            .await
            .expect("second resolved address should connect");

        drop(stream);
        drop(listener);
    }

    #[tokio::test]
    async fn direct_tcp_winner_cancels_pending_hedged_attempt() {
        let loser_cancelled = Arc::new(AtomicBool::new(false));
        let attempt_count = Arc::new(AtomicUsize::new(0));
        let planned_attempts = vec![
            DirectStreamAttempt {
                endpoint: "127.0.0.1:443".parse().unwrap(),
                path: None,
            },
            DirectStreamAttempt {
                endpoint: "127.0.0.2:443".parse().unwrap(),
                path: None,
            },
        ];
        let loser = loser_cancelled.clone();
        let started = attempt_count.clone();
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            run_direct_stream_attempts(
                planned_attempts,
                1,
                DIRECT_TCP_PARALLEL_LIMIT,
                DIRECT_TCP_HEDGE_DELAY,
                tokio::time::Instant::now() + Duration::from_secs(2),
                move |active, attempt| {
                    let attempt_number = started.fetch_add(1, Ordering::SeqCst);
                    if attempt_number == 0 {
                        let loser = loser.clone();
                        active.push(
                            async move {
                                let _guard = FutureDropGuard(loser);
                                std::future::pending::<std::io::Result<()>>().await
                            }
                            .map(move |result| (attempt, result))
                            .boxed(),
                        );
                    } else {
                        active.push(
                            async move { Ok(()) }
                                .map(move |result| (attempt, result))
                                .boxed(),
                        );
                    }
                },
                |_, _| {},
            ),
        )
        .await
        .expect("hedged DIRECT TCP attempt race must remain bounded");

        let DirectStreamAttemptOutcome::Connected { attempt, .. } = outcome else {
            panic!("the second hedged attempt should win");
        };
        assert_eq!(
            attempt.endpoint,
            "127.0.0.2:443".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(attempt_count.load(Ordering::SeqCst), 2);
        assert!(
            loser_cancelled.load(Ordering::SeqCst),
            "the unfinished attempt must be dropped after a winner connects"
        );
    }

    #[tokio::test]
    async fn direct_tcp_failure_starts_next_attempt_immediately() {
        let attempt_count = Arc::new(AtomicUsize::new(0));
        let failure_count = Arc::new(AtomicUsize::new(0));
        let started = attempt_count.clone();
        let failed = failure_count.clone();
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            run_direct_stream_attempts(
                vec![
                    DirectStreamAttempt {
                        endpoint: "127.0.0.1:443".parse().unwrap(),
                        path: None,
                    },
                    DirectStreamAttempt {
                        endpoint: "127.0.0.2:443".parse().unwrap(),
                        path: None,
                    },
                ],
                1,
                DIRECT_TCP_PARALLEL_LIMIT,
                Duration::from_secs(60),
                tokio::time::Instant::now() + Duration::from_secs(2),
                move |active, attempt| {
                    let attempt_number = started.fetch_add(1, Ordering::SeqCst);
                    let future = async move {
                        if attempt_number == 0 {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionRefused,
                                "controlled first-attempt failure",
                            ))
                        } else {
                            Ok(())
                        }
                    };
                    active.push(future.map(move |result| (attempt, result)).boxed());
                },
                move |_, _| {
                    failed.fetch_add(1, Ordering::SeqCst);
                },
            ),
        )
        .await
        .expect("a failed DIRECT TCP attempt must advance without waiting for hedge delay");

        let DirectStreamAttemptOutcome::Connected { attempt, .. } = outcome else {
            panic!("the next attempt should win after the first attempt fails");
        };
        assert_eq!(
            attempt.endpoint,
            "127.0.0.2:443".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(attempt_count.load(Ordering::SeqCst), 2);
        assert_eq!(failure_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn direct_tcp_deadline_cancels_attempts_at_parallel_limit() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let attempt_count = Arc::new(AtomicUsize::new(0));
        let planned_attempts = (1..=3)
            .map(|octet| DirectStreamAttempt {
                endpoint: format!("127.0.0.{octet}:443").parse().unwrap(),
                path: None,
            })
            .collect();
        let drop_signal = cancelled.clone();
        let started = attempt_count.clone();
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            run_direct_stream_attempts(
                planned_attempts,
                1,
                DIRECT_TCP_PARALLEL_LIMIT,
                Duration::ZERO,
                tokio::time::Instant::now() + Duration::from_millis(50),
                move |active, attempt| {
                    started.fetch_add(1, Ordering::SeqCst);
                    let drop_signal = drop_signal.clone();
                    active.push(
                        async move {
                            let _guard = FutureDropGuard(drop_signal);
                            std::future::pending::<std::io::Result<()>>().await
                        }
                        .map(move |result| (attempt, result))
                        .boxed(),
                    );
                },
                |_, _| {},
            ),
        )
        .await
        .expect("the DIRECT TCP attempt deadline must be bounded");

        assert!(matches!(
            outcome,
            DirectStreamAttemptOutcome::Exhausted { timed_out: true }
        ));
        assert_eq!(
            attempt_count.load(Ordering::SeqCst),
            DIRECT_TCP_PARALLEL_LIMIT,
            "the hedge scheduler must not exceed its parallel attempt limit"
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "deadline expiration must drop pending socket attempts"
        );
    }

    #[tokio::test]
    async fn direct_tcp_total_budget_includes_and_cancels_dns() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let resolver: crate::app::dns::ThreadSafeDNSResolver =
            Arc::new(PendingResolveAllResolver {
                cancelled: cancelled.clone(),
            });
        let selection = crate::app::flow::DirectPathSelection::default();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            DirectConnector::new().connect_stream_with_path_selection_result(
                resolver,
                "pending.example.test",
                443,
                None,
                &selection,
                #[cfg(target_os = "linux")]
                None,
            ),
        )
        .await
        .expect("DIRECT TCP DNS must finish within the total attempt budget");
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("pending DNS unexpectedly produced a connection"),
        };

        assert!(
            error
                .get_ref()
                .is_some_and(|inner| inner.is::<DialDnsError>())
        );
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("DNS resolution exceeded"));
        assert!(
            cancelled.load(Ordering::SeqCst),
            "the timed out DNS future must be dropped"
        );
    }

    #[tokio::test]
    async fn proxy_endpoint_total_budget_includes_and_cancels_dns() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let resolver: crate::app::dns::ThreadSafeDNSResolver =
            Arc::new(PendingResolveAllResolver {
                cancelled: cancelled.clone(),
            });
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            DirectConnector::new().connect_stream(
                resolver,
                "pending-proxy.example.test",
                443,
                None,
                #[cfg(target_os = "linux")]
                None,
            ),
        )
        .await
        .expect("proxy endpoint DNS must finish within the total attempt budget");
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("pending DNS unexpectedly produced a proxy connection"),
        };

        assert!(
            error
                .get_ref()
                .is_some_and(|inner| inner.is::<DialDnsError>())
        );
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            error
                .to_string()
                .contains("proxy endpoint DNS resolution exceeded")
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "the timed out DNS future must be dropped"
        );
    }

    #[tokio::test]
    async fn proxy_endpoint_connector_enforces_the_latest_explicit_interface() {
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot {
            path_candidates: vec![candidate(
                "wifi0",
                4,
                Ipv4Addr::new(192, 0, 2, 10),
                DefaultRouteEvidence::PrimaryDefaultRoute,
                BindingStatus::Verified,
            )],
            ..Default::default()
        });
        let source = NetworkPathSource::default();
        source
            .attach(Arc::new(tokio::sync::RwLock::new(status)))
            .await;

        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_all()
            .withf(|host, enhanced| host == "proxy.test" && !enhanced)
            .once()
            .returning(|_, _| Ok(vec!["127.0.0.1".parse().unwrap()]));
        let error = match DirectConnector::with_path_source(source)
            .connect_stream(
                Arc::new(resolver),
                "proxy.test",
                443,
                Some(&outbound_interface("missing0", 99)),
                #[cfg(target_os = "linux")]
                None,
            )
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("connector silently used an unconfigured interface"),
        };
        assert!(
            error
                .to_string()
                .contains("required proxy endpoint path unavailable")
        );
    }

    #[test]
    fn happy_eyeballs_interleaves_address_families() {
        let addresses = ["192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"]
            .map(|address| address.parse().unwrap())
            .to_vec();

        assert_eq!(
            super::interleave_ip_families(addresses),
            ["192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2",]
                .map(|address| address.parse::<IpAddr>().unwrap())
        );
    }
}
