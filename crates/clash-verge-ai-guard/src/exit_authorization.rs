//! Backend-only evidence contract. Never accept this object from frontend IPC or saved claims.
//! Neither an IP echo nor an anonymous target response proves the target's observed source IP.
use serde_yaml_ng::Mapping;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Clone, PartialEq)]
pub struct Binding {
    pub session: String,
    pub generation: u64,
    pub configuration: Mapping,
}
#[derive(Clone)]
pub enum Policy {
    /// User independently supplies the expected egress, not the SOCKS server address.
    Fixed(IpAddr),
    /// Explicit acceptance of IPPure's third-party classification, not an absolute guarantee.
    IpPureResidential,
}
#[derive(Clone)]
pub struct Sample<T> {
    pub binding: Binding,
    pub observed: Instant,
    pub value: T,
}
#[derive(Clone)]
pub struct Classification {
    pub ip: IpAddr,
    pub residential: bool,
}
#[derive(Clone)]
pub struct Route {
    pub residential_chain: bool,
    pub no_fallback: bool,
}
#[derive(Clone)]
pub struct Evidence {
    pub policy: Policy,
    pub echo: Sample<IpAddr>,
    pub classification: Option<Sample<Classification>>,
    pub claude: Sample<Route>,
    pub channel_safety_confirmed: bool,
}
impl Evidence {
    pub fn valid(&self, binding: &Binding, now: Instant) -> bool {
        if crate::config::residential_chain(&binding.configuration).is_err()
            || binding.session.is_empty()
            || !self.channel_safety_confirmed
        {
            return false;
        }
        let fresh = |b: &Binding, at: Instant| b == binding && now.checked_duration_since(at).is_some();
        if !fresh(&self.echo.binding, self.echo.observed)
            || !fresh(&self.claude.binding, self.claude.observed)
            || !self.claude.value.residential_chain
            || !self.claude.value.no_fallback
        {
            return false;
        }
        match self.policy {
            Policy::Fixed(ip) => ip == self.echo.value,
            Policy::IpPureResidential => self
                .classification
                .as_ref()
                .is_some_and(|c| fresh(&c.binding, c.observed) && c.value.ip == self.echo.value && c.value.residential),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Binding, Evidence, Instant) {
        let now = Instant::now();
        let b = Binding {
            session: "controlled:1".into(),
            generation: 7,
            configuration: crate::config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}, {name: AI Residential Egress, type: socks5, dialer-proxy: relay, server: exit.test, port: 1080}]").unwrap(),
        };
        let ip = "203.0.113.7".parse().unwrap();
        let route = Sample {
            binding: b.clone(),
            observed: now,
            value: Route {
                residential_chain: true,
                no_fallback: true,
            },
        };
        (
            b.clone(),
            Evidence {
                policy: Policy::Fixed(ip),
                echo: Sample {
                    binding: b,
                    observed: now,
                    value: ip,
                },
                classification: None,
                claude: route,
                channel_safety_confirmed: true,
            },
            now,
        )
    }
    #[test]
    fn exact_binding_is_mandatory_but_elapsed_time_does_not_expire_evidence() {
        let (b, e, n) = fixture();
        assert!(e.valid(&b, n));
        let mut changed = b.clone();
        changed.generation += 1;
        assert!(!e.valid(&changed, n));
        changed = b.clone();
        changed.session = "controlled:2".into();
        assert!(!e.valid(&changed, n));
        changed = b.clone();
        changed.configuration.insert("port".into(), 7890.into());
        assert!(!e.valid(&changed, n));
        assert!(e.valid(&b, n + Duration::from_secs(86400 * 365)));
        assert!(!e.valid(&b, n - Duration::from_secs(1)));
    }
    #[test]
    fn echo_alone_or_wrong_ip_cannot_authorize() {
        let (b, mut e, n) = fixture();
        e.policy = Policy::Fixed("203.0.113.8".parse().unwrap());
        assert!(!e.valid(&b, n));
        e.policy = Policy::Fixed(e.echo.value);
        e.claude.value.residential_chain = false;
        assert!(!e.valid(&b, n));
        e.claude.value.residential_chain = true;
        e.claude.value.no_fallback = false;
        assert!(!e.valid(&b, n));
    }
    #[test]
    fn dynamic_policy_needs_matching_bound_third_party_result() {
        let (b, mut e, n) = fixture();
        e.policy = Policy::IpPureResidential;
        assert!(!e.valid(&b, n));
        e.classification = Some(Sample {
            binding: b.clone(),
            observed: n,
            value: Classification {
                ip: e.echo.value,
                residential: true,
            },
        });
        assert!(e.valid(&b, n));
        e.classification.as_mut().unwrap().value.residential = false;
        assert!(!e.valid(&b, n));
        e.classification.as_mut().unwrap().value.residential = true;
        e.classification.as_mut().unwrap().binding.generation += 1;
        assert!(!e.valid(&b, n));
    }
    #[test]
    fn cleanup_and_every_route_binding_are_required() {
        let (b, mut e, n) = fixture();
        e.channel_safety_confirmed = false;
        assert!(!e.valid(&b, n));
        e.channel_safety_confirmed = true;
        e.claude.binding.session = "other".into();
        assert!(!e.valid(&b, n));
    }
}

impl<C: crate::verification::VerificationController> crate::transaction::Session<C> {
    /// Only called with the report produced inside the serialized controller transaction.
    pub fn admit_exit_report(
        &mut self,
        policy: Policy,
        report: &crate::verification::Report,
        started: Instant,
        renew: bool,
    ) -> Result<(), &'static str> {
        let receipt = self.verified_report.take();
        self.authorization = None;
        self.renewal = None;
        self.admission = None;
        let configuration = self.verification_payload()?.clone();
        let session = self
            .kernel
            .0
            .authorization_session_id(&configuration)
            .ok_or("Controlled configuration receipt unavailable")?;
        if self.guard.state != crate::guard::State::Blocked
            || report.generation != self.guard.generation
            || !report.cleanup_confirmed
            || !report.configuration_unchanged
            || report.echo.error.is_some()
            || report.echo.http_status != Some(200)
            || !report.echo.residential_chain
        {
            return Err("Exit collection incomplete; blocked");
        }
        let ip = report
            .echo
            .echo_ip
            .as_ref()
            .and_then(|v| v.parse().ok())
            .ok_or("Exit IP unavailable")?;
        let binding = Binding {
            session,
            generation: self.guard.generation,
            configuration,
        };
        let receipt = receipt.ok_or("Controlled verification receipt unavailable")?;
        if receipt.report != *report || !receipt.ticket.matches(&binding, Instant::now()) {
            return Err("Controlled verification receipt changed or expired");
        }
        let route = |o: &crate::verification::Observation| Sample {
            binding: binding.clone(),
            observed: started,
            value: Route {
                residential_chain: o.residential_chain && o.error.is_none() && o.http_status.is_some(),
                no_fallback: o.residential_chain,
            },
        };
        let classification = report.ippure.as_ref().and_then(|o| {
            if o.http_status != Some(200) || o.error.is_some() || !o.residential_chain {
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
        let e = Evidence {
            policy: policy.clone(),
            echo: Sample {
                binding: binding.clone(),
                observed: started,
                value: ip,
            },
            classification,
            claude: route(&report.claude),
            channel_safety_confirmed: true,
        };
        if !e.valid(&binding, Instant::now()) {
            return Err("Residential policy or collected evidence rejected; blocked");
        }
        self.authorization = Some(e);
        self.admission = Some(receipt.ticket);
        self.renewal = renew.then_some(policy);
        Ok(())
    }
    pub fn renewal_due(&self) -> Option<Policy> {
        if self.guard.state != crate::guard::State::Ready {
            return None;
        }
        let proof = self.authorization.as_ref()?;
        (proof.echo.observed.elapsed() >= Duration::from_secs(300))
            .then(|| self.renewal.clone())
            .flatten()
    }
    pub fn pause_for_renewal(&mut self) {
        self.authorization = None;
        self.renewal = None;
        self.admission = None;
        self.verified_report = None;
        self.guard.barrier(&mut self.kernel, false);
    }
}
