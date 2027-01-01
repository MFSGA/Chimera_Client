//! An application is an instance-scoped executable basename key. Unknown
//! processes cannot be counted as either a single app or multiple peers.
use std::{cmp::Reverse, collections::HashMap};

use serde_json::{Value, json};
use uuid::Uuid;

use super::{Cause, Lookup, Network, Sample, Snapshot};

const APP_LIMIT: usize = 12;

#[derive(Default)]
pub(super) struct Stats {
    pub attempts: usize,
    pub opened: usize,
    pub replies: usize,
    pub silent: usize,
    pub errors: usize,
    negative_dns: usize,
    unknown_io: usize,
    failures: Vec<(Cause, usize)>,
    latest: Option<Uuid>,
    latest_failure: Option<Uuid>,
}

impl Stats {
    // The runtime yields newest decisions first.
    pub fn record(&mut self, s: &Sample) {
        self.attempts += 1;
        self.latest.get_or_insert(s.id);
        if matches!(
            s.dns,
            Lookup::NoData
                | Lookup::NxDomain
                | Lookup::ServFail
                | Lookup::Refused
                | Lookup::OtherResponse
                | Lookup::ExchangeFailed
                | Lookup::Mixed
        ) {
            self.negative_dns += 1;
        }
        if !s.opened() {
            self.latest_failure.get_or_insert(s.id);
            if let Some((_, n)) = self
                .failures
                .iter_mut()
                .find(|(cause, _)| *cause == s.cause)
            {
                *n += 1;
            } else {
                self.failures.push((s.cause, 1));
            }
            return;
        }
        self.opened += 1;
        // A UDP association may serve more than one target.
        if s.protocol == Some(Network::Tcp) {
            self.replies += usize::from(s.received == Some(true));
            self.silent += usize::from(s.silent());
            self.errors += usize::from(s.io_error());
            self.unknown_io += usize::from(s.received.is_none());
        }
    }

    pub fn failed(&self) -> usize {
        self.attempts - self.opened
    }

    pub fn summary(&self) -> Value {
        let causes: Vec<_> = self
            .failures
            .iter()
            .map(|(cause, n)| json!({"cause":cause,"count":n}))
            .collect();
        json!({"attempts":self.attempts,"opened":self.opened,"dialFailed":self.failed(),
            "tcpWithReceivedData":self.replies,"tcpSilentClosures":self.silent,"tcpIoErrors":self.errors,
            "tcpLifecycleUnavailable":self.unknown_io,"targetDnsWithoutAddresses":self.negative_dns,
            "latestFlowId":self.latest,"latestFailureId":self.latest_failure,"failureCauses":causes})
    }
}

pub(super) fn report(snapshot: &Snapshot, anchor: &Sample) -> Value {
    let mut apps: HashMap<u64, Stats> = HashMap::new();
    let mut unknown = Stats::default();
    let mut all = Stats::default();
    let mut other = Stats::default();
    let mut excluded = 0;
    for s in &snapshot.samples {
        if !s.comparable() || s.conflict() {
            excluded += 1;
            continue;
        }
        if !s.same_route {
            other.record(s);
            continue;
        }
        all.record(s);
        if let Some(key) = s.app {
            apps.entry(key).or_default().record(s);
        } else {
            unknown.record(s);
        }
    }
    let named = apps.len();
    let failed = apps.values().filter(|a| a.failed() > 0).count();
    let matching = apps
        .values()
        .filter(|a| a.failures.iter().any(|(cause, _)| *cause == anchor.cause))
        .count();
    let responsive_peers = apps
        .iter()
        .filter(|(key, a)| {
            Some(**key) != anchor.app
                && a.failed() == 0
                && a.replies > 0
                && a.errors == 0
                && a.silent == 0
        })
        .count();
    let signal = if !anchor.comparable() || anchor.conflict() || !anchor.same_route {
        "anchor_unavailable"
    } else if named == 0 {
        "no_identified_applications"
    } else if matching >= 2 && anchor.cause != Cause::Unknown {
        "same_failure_across_applications"
    } else if failed >= 2 {
        "failures_across_applications"
    } else if failed == 1
        && responsive_peers > 0
        && anchor.app.is_some()
        && !anchor.opened()
    {
        "one_failing_application_with_responsive_peers"
    } else if all.failed() == 0 {
        "no_dial_failures_observed"
    } else {
        "insufficient_evidence"
    };
    let mut ranked: Vec<_> = apps.into_iter().collect();
    ranked.sort_unstable_by_key(|(key, a)| {
        (
            Some(*key) != anchor.app,
            Reverse(a.failed()),
            Reverse(a.attempts),
            *key,
        )
    });
    let rows: Vec<_> = ranked
        .into_iter()
        .take(APP_LIMIT)
        .map(|(key, a)| {
            let mut row = a.summary();
            row["processKey"] = json!(format!("{key:016x}"));
            row
        })
        .collect();
    json!({"signal":signal,"scope":"same_target_protocol_and_logical_outbound","protocol":anchor.protocol,
        "anchorProcessKey":anchor.key(),"identifiedApplications":named,"applicationsWithDialFailures":failed,
        "applicationsMatchingAnchorCause":matching,"responsivePeerApplications":responsive_peers,
        "applications":rows,"truncated":named>APP_LIMIT,"unidentified":unknown.summary(),"total":all.summary(),
        "otherLogicalOutbounds":other.summary(),"excluded":excluded,
        "limits":["basename_keys_can_collide","unknown_processes_not_counted_as_apps","udp_association_only",
        "received_bytes_do_not_prove_service_health","shared_symptoms_do_not_prove_a_common_cause"]})
}
