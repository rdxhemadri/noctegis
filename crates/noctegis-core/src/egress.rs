use std::net::IpAddr;

use crate::error::{Error, Result};
use crate::policy::{Action, Policy};

/// Built-in catalog of high-confidence analytics, telemetry, crash-reporting
/// and advertising endpoints. Users can override any entry with an explicit
/// `allow` rule, or disable the catalog with `egress.block_telemetry = false`.
///
/// This list is intentionally conservative. It is a starting point maintained
/// in-tree so every change is reviewable, not a complete ad-blocking list.
pub const TELEMETRY_PATTERNS: &[&str] = &[
    "*.google-analytics.com",
    "*.googletagmanager.com",
    "*.doubleclick.net",
    "*.googlesyndication.com",
    "*.googleadservices.com",
    "*.scorecardresearch.com",
    "*.quantserve.com",
    "*.hotjar.com",
    "*.fullstory.com",
    "*.mixpanel.com",
    "*.amplitude.com",
    "*.segment.io",
    "*.segment.com",
    "*.sentry.io",
    "*.bugsnag.com",
    "*.newrelic.com",
    "*.datadoghq.com",
    "*.branch.io",
    "*.adjust.com",
    "*.appsflyer.com",
    "*.crashlytics.com",
    "*.criteo.com",
    "*.taboola.com",
    "*.outbrain.com",
    "*.adnxs.com",
    "*.adsrvr.org",
    "*.clarity.ms",
    "*.connect.facebook.net",
    "*.analytics.tiktok.com",
    "bat.bing.com",
    "*.app-measurement.com",
    "*.posthog.com",
    "*.plausible.io",
    "*.matomo.cloud",
    "*.heapanalytics.com",
    "*.flurry.com",
    "*.logrocket.com",
    "*.smartlook.com",
    "*.mouseflow.com",
    "*.quantummetric.com",
    "*.rollbar.com",
    "*.raygun.io",
    "*.airbrake.io",
    "*.honeybadger.io",
    "*.instabug.com",
    "*.nr-data.net",
    "*.omtrdc.net",
    "*.2o7.net",
    "*.demdex.net",
    "*.amazon-adsystem.com",
    "*.moatads.com",
    "*.hs-analytics.net",
    "*.onesignal.com",
    "*.braze.com",
    "*.statcounter.com",
    "*.umeng.com",
    "*.cnzz.com",
    "hm.baidu.com",
];

/// A hostname pattern. `*.example.com` matches both `example.com` and any
/// subdomain of it; `example.com` matches only the exact host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPattern {
    pub raw: String,
    pub wildcard: bool,
    suffix: String,
}

impl DomainPattern {
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return Err("pattern is empty".into());
        }
        if trimmed.chars().any(|c| c.is_whitespace()) {
            return Err("pattern contains whitespace".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        let (wildcard, suffix) = match lower.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, lower.as_str()),
        };
        if suffix.contains('*') {
            return Err("wildcard is only allowed as a leading '*.'".into());
        }
        if suffix.parse::<IpAddr>().is_ok() {
            if wildcard {
                return Err("wildcards cannot be used with IP addresses".into());
            }
        } else {
            validate_hostname(suffix)?;
        }
        let suffix = suffix.to_string();
        Ok(Self {
            raw: lower,
            wildcard,
            suffix,
        })
    }

    pub fn matches(&self, normalized_host: &str) -> bool {
        if self.wildcard {
            normalized_host == self.suffix
                || normalized_host
                    .strip_suffix(&self.suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        } else {
            normalized_host == self.suffix
        }
    }
}

fn validate_hostname(host: &str) -> std::result::Result<(), String> {
    if host.is_empty() {
        return Err("host is empty".into());
    }
    if host.len() > 253 {
        return Err("host is longer than 253 characters".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("host has an empty label".into());
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("host label must be 1-63 characters".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("host label cannot start or end with '-'".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("host contains characters outside [a-z0-9-.]".into());
        }
    }
    Ok(())
}

/// Lowercase, strip brackets around IPv6 literals and a trailing root dot,
/// then validate as an IP literal or DNS hostname.
pub fn normalize_host(input: &str) -> std::result::Result<String, &'static str> {
    let mut host = input.trim();
    if host.starts_with('[') && host.ends_with(']') {
        host = &host[1..host.len() - 1];
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("host is empty");
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host);
    }
    validate_hostname(&host).map_err(|_| "invalid hostname")?;
    Ok(host)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDecision {
    pub host: String,
    pub action: Action,
    /// Stable machine-readable reason code (for audit logs and tests).
    pub reason: &'static str,
    /// The rule or catalog entry that produced the decision, when applicable.
    pub rule: Option<String>,
}

impl EgressDecision {
    pub fn allowed(&self) -> bool {
        self.action == Action::Allow
    }
}

/// Deterministic egress policy engine.
///
/// Precedence: explicit deny > explicit allow > telemetry catalog > default.
#[derive(Debug, Clone)]
pub struct EgressEngine {
    default_action: Action,
    block_telemetry: bool,
    allow: Vec<DomainPattern>,
    deny: Vec<DomainPattern>,
    telemetry: Vec<DomainPattern>,
}

impl EgressEngine {
    pub fn from_policy(policy: &Policy) -> Result<Self> {
        policy.validate()?;
        let compile = |patterns: &[String]| -> Result<Vec<DomainPattern>> {
            patterns
                .iter()
                .map(|p| DomainPattern::parse(p).map_err(Error::Config))
                .collect()
        };
        let telemetry = TELEMETRY_PATTERNS
            .iter()
            .map(|p| DomainPattern::parse(p).map_err(Error::Config))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            default_action: policy.egress.default_action,
            block_telemetry: policy.egress.block_telemetry,
            allow: compile(&policy.egress.allow)?,
            deny: compile(&policy.egress.deny)?,
            telemetry,
        })
    }

    pub fn evaluate(&self, host: &str) -> EgressDecision {
        let normalized = match normalize_host(host) {
            Ok(h) => h,
            Err(_) => {
                return EgressDecision {
                    host: host.to_string(),
                    action: Action::Deny,
                    reason: "invalid_host",
                    rule: None,
                };
            }
        };

        if let Some(p) = self.deny.iter().find(|p| p.matches(&normalized)) {
            return EgressDecision {
                host: normalized,
                action: Action::Deny,
                reason: "explicit_deny",
                rule: Some(p.raw.clone()),
            };
        }
        if let Some(p) = self.allow.iter().find(|p| p.matches(&normalized)) {
            return EgressDecision {
                host: normalized,
                action: Action::Allow,
                reason: "explicit_allow",
                rule: Some(p.raw.clone()),
            };
        }
        if self.block_telemetry {
            if let Some(p) = self.telemetry.iter().find(|p| p.matches(&normalized)) {
                return EgressDecision {
                    host: normalized,
                    action: Action::Deny,
                    reason: "telemetry_block",
                    rule: Some(p.raw.clone()),
                };
            }
        }

        match self.default_action {
            Action::Allow => EgressDecision {
                host: normalized,
                action: Action::Allow,
                reason: "default_allow",
                rule: None,
            },
            Action::Deny => EgressDecision {
                host: normalized,
                action: Action::Deny,
                reason: "default_deny",
                rule: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_with(mutate: impl FnOnce(&mut Policy)) -> EgressEngine {
        let mut policy = Policy::default();
        mutate(&mut policy);
        EgressEngine::from_policy(&policy).unwrap()
    }

    #[test]
    fn default_policy_allows_general_hosts_and_blocks_telemetry() {
        let engine = engine_with(|_| {});
        let ok = engine.evaluate("example.com");
        assert!(ok.allowed());
        assert_eq!(ok.reason, "default_allow");

        let blocked = engine.evaluate("www.google-analytics.com");
        assert!(!blocked.allowed());
        assert_eq!(blocked.reason, "telemetry_block");
        assert_eq!(blocked.rule.as_deref(), Some("*.google-analytics.com"));

        // Wildcards also cover the apex domain.
        let apex = engine.evaluate("sentry.io");
        assert_eq!(apex.reason, "telemetry_block");
    }

    #[test]
    fn expanded_telemetry_catalog_blocks_representative_endpoints() {
        let engine = engine_with(|_| {});
        let blocked = [
            // Analytics and session replay
            "www.google-analytics.com",
            "analytics.tiktok.com",
            "bat.bing.com",
            "firebaselogging-pa.app-measurement.com",
            "us.i.posthog.com",
            "plausible.io",
            "my-site.matomo.cloud",
            "heapanalytics.com",
            "data.flurry.com",
            "cdn.logrocket.com",
            "web.smartlook.com",
            "cdn.mouseflow.com",
            "collect.quantummetric.com",
            // Crash and error reporting
            "api.rollbar.com",
            "api.raygun.io",
            "api.airbrake.io",
            "api.honeybadger.io",
            "api.instabug.com",
            "bam.nr-data.net",
            // Advertising and measurement
            "omtrdc.net",
            "metric.2o7.net",
            "dpm.demdex.net",
            "c.amazon-adsystem.com",
            "px.moatads.com",
            "js.hs-analytics.net",
            "onesignal.com",
            "sdk.braze.com",
            "statcounter.com",
            "www.umeng.com",
            "cnzz.com",
            "hm.baidu.com",
        ];
        for host in blocked {
            let decision = engine.evaluate(host);
            assert!(!decision.allowed(), "{host} should be blocked");
            assert_eq!(decision.reason, "telemetry_block", "{host}");
        }

        // Unrelated lookalikes must not be caught by the catalog.
        for host in [
            "notbat.bing.com",
            "example.com",
            "plausible.io.evil.test",
            "myplausible.io",
            "hn.baidu.com",
        ] {
            assert_eq!(engine.evaluate(host).reason, "default_allow", "{host}");
        }
    }

    #[test]
    fn explicit_rules_override_catalog_and_defaults() {
        let engine = engine_with(|p| {
            p.egress.allow = vec!["sentry.io".into(), "*.trusted.example".into()];
            p.egress.deny = vec!["sentry.io".into(), "*.blocked.example".into()];
        });
        // deny beats allow
        assert_eq!(engine.evaluate("sentry.io").reason, "explicit_deny");
        // allow beats telemetry catalog
        assert_eq!(
            engine.evaluate("events.sentry.io").reason,
            "telemetry_block"
        );
        // wildcard allow matches apex and subdomains
        assert_eq!(
            engine.evaluate("api.trusted.example").reason,
            "explicit_allow"
        );
        assert_eq!(engine.evaluate("trusted.example").reason, "explicit_allow");
        // suffix lookalike must not match
        assert_eq!(
            engine.evaluate("nottrusted.example").reason,
            "default_allow"
        );
        // wildcard deny
        assert_eq!(engine.evaluate("a.blocked.example").reason, "explicit_deny");
    }

    #[test]
    fn allow_rule_with_wildcard_overrides_telemetry() {
        let engine = engine_with(|p| {
            p.egress.allow = vec!["*.sentry.io".into()];
        });
        assert_eq!(engine.evaluate("sentry.io").reason, "explicit_allow");
        assert_eq!(engine.evaluate("events.sentry.io").reason, "explicit_allow");
    }

    #[test]
    fn default_deny_is_allowlist_only_and_telemetry_can_be_disabled() {
        let engine = engine_with(|p| {
            p.egress.default_action = Action::Deny;
            p.egress.allow = vec!["api.github.com".into()];
        });
        assert_eq!(engine.evaluate("api.github.com").reason, "explicit_allow");
        assert_eq!(engine.evaluate("example.com").reason, "default_deny");
        assert_eq!(
            engine.evaluate("www.google-analytics.com").reason,
            "telemetry_block"
        );

        let engine = engine_with(|p| {
            p.egress.default_action = Action::Deny;
            p.egress.block_telemetry = false;
            p.egress.allow = vec!["api.github.com".into()];
        });
        assert_eq!(
            engine.evaluate("www.google-analytics.com").reason,
            "default_deny"
        );
    }

    #[test]
    fn host_normalization_and_validation() {
        assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_host("[::1]").unwrap(), "::1");
        assert_eq!(normalize_host("127.0.0.1").unwrap(), "127.0.0.1");

        let engine = engine_with(|_| {});
        assert_eq!(engine.evaluate("bad host").reason, "invalid_host");
        assert_eq!(engine.evaluate("").reason, "invalid_host");
        assert_eq!(engine.evaluate("http://example.com").reason, "invalid_host");
        assert_eq!(engine.evaluate("*.example.com").reason, "invalid_host");
        assert!(!engine.evaluate("bad host").allowed());
    }

    #[test]
    fn wildcard_matching_requires_label_boundary() {
        let pattern = DomainPattern::parse("*.example.com").unwrap();
        assert!(pattern.matches("example.com"));
        assert!(pattern.matches("a.example.com"));
        assert!(pattern.matches("a.b.example.com"));
        assert!(!pattern.matches("badexample.com"));
        assert!(!pattern.matches("example.com.evil.test"));

        let exact = DomainPattern::parse("example.com").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("www.example.com"));
    }

    #[test]
    fn rejects_invalid_patterns() {
        for bad in [
            "",
            "*",
            "*.com*",
            "foo.*.example",
            "exa mple.com",
            "https://example.com",
            "example.com/path",
            "-bad.example",
            "*.127.0.0.1",
            "a..example",
        ] {
            assert!(DomainPattern::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn telemetry_catalog_is_valid_and_has_no_duplicates() {
        let mut seen = std::collections::BTreeSet::new();
        for pattern in TELEMETRY_PATTERNS {
            assert!(
                DomainPattern::parse(pattern).is_ok(),
                "bad catalog entry {pattern}"
            );
            assert!(seen.insert(*pattern), "duplicate catalog entry {pattern}");
        }
    }
}
