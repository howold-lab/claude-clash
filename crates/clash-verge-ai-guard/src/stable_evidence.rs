//! Same-generation egress renewal. The retained entry is not an unrestricted proxy.
use crate::{
    config,
    exit_authorization::{Binding, Classification, Evidence, Policy, Route, Sample},
    guard::State,
    transaction::Session,
    verification::{Channel, Report, StableProbe, Target, VerificationController, failed},
};
use std::time::{Instant, SystemTime};
impl<C: VerificationController> Session<C> {
    pub fn retire_evidence_entry(&mut self) -> bool {
        self.authorization = None;
        self.renewal = None;
        self.admission = None;
        self.verified_report = None;
        self.retire_probe()
    }
    pub fn collect_stable(
        &mut self,
        policy: Policy,
        candidate: &Channel,
        current: &dyn Fn() -> bool,
        started: Instant,
        renew: bool,
    ) -> config::Result<Report> {
        let result = self.collect_stable_inner(policy, candidate, current, started, renew);
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    fn collect_stable_inner(
        &mut self,
        policy: Policy,
        candidate: &Channel,
        current: &dyn Fn() -> bool,
        started: Instant,
        renew: bool,
    ) -> config::Result<Report> {
        if !current() || !matches!(self.guard.state, State::Blocked | State::Ready) {
            return Err("Egress verification is not in a safe state");
        }
        self.admission = None;
        self.verified_report = None;
        let was_ready = self.guard.state == State::Ready;
        if was_ready && !self.status().exit_verified {
            return Err("Existing evidence no longer matches the controlled chain");
        }
        let admitted = || current();
        if self.stable_probe.is_none() {
            if was_ready {
                return Err("A stable entry must be installed while blocked");
            }
            let base = self.verification_payload()?.clone();
            let overlay = candidate.evidence_overlay(&base)?;
            let yaml = serde_yaml_ng::to_string(&overlay).map_err(|_| "Probe configuration encoding failed")?;
            self.stable_probe = Some(StableProbe {
                channel: candidate.clone(),
                base: base.clone(),
            });
            self.active_payload = Some(overlay.clone());
            let loaded = self.kernel.0.load_memory(&yaml).is_ok();
            self.guard.barrier(&mut self.kernel, false);
            if !loaded || self.guard.state != State::Blocked || !admitted() {
                // This transaction may have applied despite a timeout. Restore its original bytes once.
                let restored = serde_yaml_ng::to_string(&base)
                    .ok()
                    .is_some_and(|v| self.kernel.0.load_memory(&v).is_ok());
                self.guard.barrier(&mut self.kernel, false);
                if restored && self.guard.state == State::Blocked && self.kernel.0.probe_listener_absent(candidate.port)
                {
                    self.stable_probe = None;
                    self.active_payload = Some(base);
                }
                return Err("Evidence entry setup failed; restoration must be confirmed");
            }
        }
        let lease = self.stable_probe.as_ref().ok_or("Evidence entry unavailable")?;
        let channel = lease.channel.clone();
        let payload = self.verification_payload()?.clone();
        if lease.channel.evidence_overlay(&lease.base)? != payload || !self.kernel.0.policy_intact().unwrap_or(false) {
            return Err("Evidence entry or protected rules changed");
        }
        let receipt = self
            .kernel
            .0
            .authorization_session_id(&payload)
            .ok_or("Chain identity unavailable")?;
        let echo = self.kernel.0.exchange(&channel, Target::Echo, &admitted);
        if !admitted()
            || self.kernel.0.authorization_session_id(&payload).as_ref() != Some(&receipt)
            || echo.error.is_some()
            || echo.http_status != Some(200)
            || !echo.residential_chain
        {
            return Err("Egress echo failed or chain changed");
        }
        let ip = echo
            .echo_ip
            .as_ref()
            .and_then(|v| v.parse().ok())
            .ok_or("Egress IP unavailable")?;
        let ippure = if matches!(policy, Policy::IpPureResidential) {
            Some(self.kernel.0.exchange(&channel, Target::IpPure, &admitted))
        } else {
            None
        };
        if !admitted()
            || self.kernel.0.authorization_session_id(&payload).as_ref() != Some(&receipt)
            || !self.kernel.0.policy_intact().unwrap_or(false)
            || self.verification_payload()? != &payload
        {
            return Err("Renewal cancelled or changed configuration");
        }
        // Classify failed observations before admission. These fixed codes contain no
        // response bodies, credentials, URLs, or provider-controlled error text.
        if let Some(observation) = &ippure {
            if observation.http_status != Some(200) {
                return Err("ippure_http_or_transport_failed");
            }
            if !observation.residential_chain {
                return Err("ippure_route_unconfirmed");
            }
            if observation.error.is_some() {
                return Err("ippure_response_invalid");
            }
            let classified_ip = observation
                .echo_ip
                .as_ref()
                .and_then(|value| value.parse::<std::net::IpAddr>().ok())
                .ok_or("ippure_ip_missing")?;
            if classified_ip != ip {
                return Err("exit_ip_mismatch");
            }
            match observation.is_residential {
                Some(true) => {}
                Some(false) => return Err("ippure_not_residential"),
                None => return Err("ippure_classification_missing"),
            }
        }
        let binding = Binding {
            session: receipt,
            generation: self.guard.generation,
            configuration: payload,
        };
        let classification = ippure.as_ref().and_then(|o| {
            if o.error.is_some() || o.http_status != Some(200) || !o.residential_chain {
                return None;
            }
            Some(Sample {
                binding: binding.clone(),
                observed: started,
                value: Classification {
                    ip: o.echo_ip.as_ref()?.parse().ok()?,
                    residential: o.is_residential?,
                },
            })
        });
        // These are exact loaded routing-policy receipts, not fabricated requests to AI services.
        let route = Sample {
            binding: binding.clone(),
            observed: started,
            value: Route {
                residential_chain: true,
                no_fallback: true,
            },
        };
        let proof = Evidence {
            policy: policy.clone(),
            echo: Sample {
                binding: binding.clone(),
                observed: started,
                value: ip,
            },
            classification,
            claude: route,
            channel_safety_confirmed: true,
        };
        if !proof.valid(&binding, Instant::now()) || !admitted() {
            return Err("Residential policy or renewal identity rejected");
        }
        self.authorization = Some(proof);
        if !was_ready {
            self.admission = Some(crate::transaction::AdmissionTicket { binding, issued_at: Instant::now() });
        }
        self.renewal = renew.then_some(policy);
        self.reset_probe_clock();
        Ok(Report {
            generation: self.guard.generation,
            observed_at_ms: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|v| v.as_millis() as u64)
                .unwrap_or(0),
            echo,
            claude: failed(Target::Claude, "not_requested"),
            chatgpt: failed(Target::Chatgpt, "not_requested"),
            ippure,
            authorization_admitted: true,
            channel_retained: true,
            route_basis: "controlled_configuration",
            session_id: None,
            probe_id: None,
            configuration_unchanged: true,
            claude_seen_ip: None,
            cleanup_confirmed: false,
        })
    }
}
