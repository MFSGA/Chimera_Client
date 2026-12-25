//! Racing a configured set of DNS upstreams and classifying their answers.

use std::time::Duration;

use futures::StreamExt;
use hickory_proto::op;
use tracing::{debug, error, warn};

use crate::{Error, dns::ThreadSafeDNSClient};

use super::EnhancedResolver;

pub(super) async fn exchange(
    clients: &[ThreadSafeDNSClient],
    message: &op::Message,
    strict_node_answers: bool,
) -> anyhow::Result<op::Message> {
    if clients.is_empty() {
        return Err(
            Error::DNSError("no DNS clients available for query".into()).into()
        );
    }

    let query_name = EnhancedResolver::domain_name_of_message(message)
        .unwrap_or_else(|| "<invalid-query>".to_string());
    let query_type = message
        .queries
        .first()
        .map(|query| query.query_type().to_string())
        .unwrap_or_else(|| "<unknown>".to_string());

    // Preserve the identity and cause of every failed upstream rather than
    // returning whichever error happens to complete last. A DNS packet
    // with SERVFAIL/REFUSED is a transport success, but not a valid
    // resolution result; keep trying other servers in that case.
    let mut pending = futures::stream::FuturesUnordered::new();
    let client_ids: Vec<String> = clients.iter().map(|client| client.id()).collect();
    for (index, client) in clients.iter().enumerate() {
        pending.push(async move { (index, client.exchange(message).await) });
    }

    let mut errors = vec![None::<String>; clients.len()];
    // A fast NXDOMAIN/NODATA should not mask an already-in-flight,
    // slightly slower positive answer from another configured upstream.
    // Bound this grace period so a stalled peer does not turn negative
    // lookups into a 10-second wait.
    const NEGATIVE_GRACE: Duration = Duration::from_millis(200);
    let mut negatives = vec![None::<op::Message>; clients.len()];
    let negative_timer = tokio::time::sleep(NEGATIVE_GRACE);
    tokio::pin!(negative_timer);
    let mut negative_pending = false;
    let timeout = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(timeout);
    let mut timed_out = false;
    let mut invalid_node_answer = None;
    while !pending.is_empty() {
        tokio::select! {
            result = pending.next() => {
                let Some((index, mut result)) = result else { break };
                // Validate each peer before the race is decided. A malformed node
                // reply must not mask a healthy, slower dedicated upstream.
                if strict_node_answers
                    && let Ok(response) = &mut result
                    && let Err(error) = EnhancedResolver::sanitize_proxy_node_answer(message, response)
                {
                    errors[index] = Some(error.to_string());
                    invalid_node_answer.get_or_insert(error);
                    continue;
                }
                let client_id = &client_ids[index];
                match result {
                    Ok(response) if response.metadata.response_code == op::ResponseCode::NoError
                        && message.queries.first().is_some_and(|query|
                            EnhancedResolver::has_positive_answer_for_query(query, &response)
                        ) => {
                        debug!(
                            client = %client_id,
                            query = %query_name,
                            record_type = %query_type,
                            answer_count = response.answers.len(),
                            "dns upstream returned a positive answer"
                        );
                        return Ok(response);
                    }
                    Ok(response) if matches!(
                        response.metadata.response_code,
                        op::ResponseCode::NoError | op::ResponseCode::NXDomain
                    ) => {
                        debug!(
                            client = %client_id,
                            query = %query_name,
                            record_type = %query_type,
                            response_code = %response.metadata.response_code,
                            "dns upstream returned a negative response"
                        );
                        negatives[index] = Some(response);
                        if !negative_pending {
                            negative_pending = true;
                            negative_timer.as_mut().reset(
                                tokio::time::Instant::now() + NEGATIVE_GRACE
                            );
                        }
                    }
                    Ok(response) => {
                        let reason = format!(
                            "DNS response code {}", response.metadata.response_code
                        );
                        warn!(
                            client = %client_id,
                            query = %query_name,
                            record_type = %query_type,
                            error = %reason,
                            "dns upstream returned a server error"
                        );
                        errors[index] = Some(reason);
                    }
                    Err(err) => {
                        error!(
                            client = %client_id,
                            query = %query_name,
                            record_type = %query_type,
                            err = %err,
                            "dns upstream query failed"
                        );
                        errors[index] = Some(err.to_string());
                    }
                }
            }
            _ = &mut negative_timer, if negative_pending => {
                break;
            }
            _ = &mut timeout => {
                timed_out = true;
                // The unfinished futures are dropped on return and never
                // reach ObservedClient::exchange's normal completion path.
                // Record only those that did not already finish.
                for (index, client) in clients.iter().enumerate() {
                    if errors[index].is_none() {
                        client.mark_query_timeout();
                    }
                }
                break;
            }
        }
    }

    // For conflicting negative responses, choose the first configured
    // upstream rather than whichever task happened to win the race.
    // Policy-selected upstreams are still isolated before batch_exchange.
    if let Some(response) = negatives.into_iter().flatten().next() {
        return Ok(response);
    }

    // Keep a rejected node's hostname out of the validation error.
    if let Some(error) = invalid_node_answer {
        return Err(error);
    }

    let details = client_ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            let reason = errors[index]
                .as_deref()
                .unwrap_or("no response before timeout");
            format!("{id}: {reason}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    Err(Error::DNSError(format!(
        "all {} DNS upstreams failed for {query_name} ({query_type}){}: {details}",
        client_ids.len(),
        if timed_out { " within 10s" } else { "" }
    ))
    .into())
}
