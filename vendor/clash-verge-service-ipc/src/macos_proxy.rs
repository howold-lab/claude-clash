//! Native proxy snapshots shared by the app and the privileged service.
use anyhow::{Result, anyhow, ensure};
use std::ptr;
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType as _},
        data::CFData,
        dictionary::{CFDictionary, CFDictionaryCreateMutableCopy, CFMutableDictionary},
        number::CFNumber,
        propertylist,
        string::CFString,
    },
    dynamic_store::SCDynamicStoreBuilder,
    preferences::SCPreferences,
    sys::preferences::{SCPreferencesGetSignature, SCPreferencesGetValue, SCPreferencesUnlock},
};
type Dict = CFDictionary<CFString, CFType>;
fn as_dict(value: CFType) -> Option<Dict> {
    value
        .downcast_into::<CFDictionary>()
        .map(|d| unsafe { Dict::wrap_under_get_rule(d.as_concrete_TypeRef()) })
}
pub struct Locked(SCPreferences, bool);
impl Drop for Locked {
    fn drop(&mut self) {
        unsafe {
            if self.1 {
                SCPreferencesUnlock(self.0.as_concrete_TypeRef());
            }
        }
    }
}
fn dict_value(dict: &Dict, key: &str) -> Result<CFType> {
    dict.find(CFString::new(key))
        .map(|v| (*v).clone())
        .ok_or_else(|| anyhow!("Required macOS preference missing"))
}
fn dict(data: &[u8]) -> Result<Dict> {
    let (raw, _) =
        propertylist::create_with_data(CFData::from_buffer(data), 0).map_err(|_| anyhow!("Invalid proxy snapshot"))?;
    as_dict(unsafe { CFType::wrap_under_create_rule(raw) }).ok_or_else(|| anyhow!("Invalid proxy snapshot type"))
}
fn bytes(d: &Dict) -> Result<Vec<u8>> {
    Ok(
        propertylist::create_data(d.as_CFTypeRef(), propertylist::kCFPropertyListBinaryFormat_v1_0)
            .map_err(|_| anyhow!("Cannot encode proxy snapshot"))?
            .bytes()
            .to_vec(),
    )
}
fn mutable(d: &Dict) -> CFMutableDictionary<CFString, CFType> {
    unsafe {
        CFMutableDictionary::wrap_under_create_rule(CFDictionaryCreateMutableCopy(
            ptr::null(),
            0,
            d.as_concrete_TypeRef(),
        ))
    }
}
pub fn active_service() -> Result<String> {
    let store = SCDynamicStoreBuilder::new("AI Residential Guard")
        .build()
        .ok_or_else(|| anyhow!("Cannot read active network service"))?;
    let value = store
        .get(CFString::new("State:/Network/Global/IPv4"))
        .and_then(|v| as_dict(v.into_CFType()))
        .ok_or_else(|| anyhow!("No primary IPv4 network service"))?;
    Ok(dict_value(&value, "PrimaryService")?
        .downcast_into::<CFString>()
        .ok_or_else(|| anyhow!("No primary service identity"))?
        .to_string())
}
impl Locked {
    pub fn read_only() -> Self {
        Self(
            SCPreferences::default(&CFString::new("AI Residential Guard proxy status")),
            false,
        )
    }

    #[cfg(feature = "standalone")]
    pub(crate) fn open_privileged() -> Result<Self> {
        use system_configuration::sys::preferences::{SCPreferencesCreate, SCPreferencesLock};
        ensure!(
            unsafe { platform_lib::geteuid() } == 0,
            "Proxy writes require the installed service"
        );
        let name = CFString::new("AI Residential Guard proxy lease");
        let raw = unsafe { SCPreferencesCreate(ptr::null(), name.as_concrete_TypeRef(), ptr::null()) };
        ensure!(!raw.is_null(), "Cannot read macOS preferences");
        let p = unsafe { SCPreferences::wrap_under_create_rule(raw) };
        ensure!(
            unsafe { SCPreferencesLock(raw, 0) } != 0,
            "Network preferences busy; no change applied"
        );
        Ok(Self(p, true))
    }
    fn services(&self) -> Result<Dict> {
        let raw = unsafe {
            SCPreferencesGetValue(
                self.0.as_concrete_TypeRef(),
                CFString::new("NetworkServices").as_concrete_TypeRef(),
            )
        };
        ensure!(!raw.is_null(), "Network preferences unavailable");
        as_dict(unsafe { CFType::wrap_under_get_rule(raw) }).ok_or_else(|| anyhow!("Network preferences invalid"))
    }
    pub fn snapshot(&self, service: &str) -> Result<Vec<u8>> {
        let s = as_dict(dict_value(&self.services()?, service)?).ok_or_else(|| anyhow!("Network service missing"))?;
        bytes(&as_dict(dict_value(&s, "Proxies")?).ok_or_else(|| anyhow!("Proxy settings missing"))?)
    }
    pub fn signature(&self) -> Result<Vec<u8>> {
        let raw = unsafe { SCPreferencesGetSignature(self.0.as_concrete_TypeRef()) };
        ensure!(!raw.is_null(), "Network configuration revision unavailable");
        Ok(unsafe { CFData::wrap_under_get_rule(raw) }.bytes().to_vec())
    }
    #[cfg(any(feature = "standalone", test))]
    pub(crate) fn write(&self, service: &str, snapshot: &[u8]) -> Result<()> {
        use system_configuration::sys::preferences::{
            SCPreferencesApplyChanges, SCPreferencesCommitChanges, SCPreferencesSetValue,
        };
        ensure!(self.1, "Read-only preferences cannot mutate system proxy");
        let services = self.services()?;
        let old = as_dict(dict_value(&services, service)?).ok_or_else(|| anyhow!("Network service missing"))?;
        let mut updated = mutable(&old);
        updated.set(CFString::new("Proxies"), dict(snapshot)?.as_CFType());
        let mut all = mutable(&services);
        all.set(CFString::new(service), updated.as_CFType());
        let raw = self.0.as_concrete_TypeRef();
        ensure!(
            unsafe {
                SCPreferencesSetValue(
                    raw,
                    CFString::new("NetworkServices").as_concrete_TypeRef(),
                    all.as_CFTypeRef(),
                )
            } != 0,
            "Proxy write staging failed"
        );
        ensure!(
            unsafe { SCPreferencesCommitChanges(raw) } != 0,
            "macOS refused proxy commit; no fallback attempted"
        );
        ensure!(
            unsafe { SCPreferencesApplyChanges(raw) } != 0,
            "Proxy committed but activation unconfirmed; recovery snapshot retained"
        );
        Ok(())
    }
}
pub fn target(original: &[u8], token: &str, port: u16) -> Result<Vec<u8>> {
    let mut d = mutable(&dict(original)?);
    for protocol in ["HTTP", "HTTPS", "SOCKS"] {
        d.set(
            CFString::new(&format!("{protocol}Enable")),
            CFNumber::from(1i32).as_CFType(),
        );
        d.set(
            CFString::new(&format!("{protocol}Proxy")),
            CFString::new("127.0.0.1").as_CFType(),
        );
        d.set(
            CFString::new(&format!("{protocol}Port")),
            CFNumber::from(i32::from(port)).as_CFType(),
        );
    }
    for flag in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
        d.set(CFString::new(flag), CFNumber::from(0i32).as_CFType());
    }
    d.set(
        CFString::new("AIResidentialGuardOwner"),
        CFString::new(token).as_CFType(),
    );
    bytes(&d.to_immutable())
}
pub fn recovery_snapshot(original: &[u8], applied: &[u8]) -> Result<Vec<u8>> {
    let original_dict = dict(original)?;
    let owner = original_dict
        .find(CFString::new("AIResidentialGuardOwner"))
        .and_then(|value| value.downcast::<CFString>().map(|owner| owner.to_string()));
    let Some(owner) = owner.filter(|owner| owner.len() == 64 && owner.bytes().all(|byte| byte.is_ascii_hexdigit()))
    else {
        return Ok(original.to_vec());
    };
    let port = dict_value(&dict(applied)?, "HTTPPort")?
        .downcast_into::<CFNumber>()
        .and_then(|value| value.to_i64())
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("Invalid guard proxy port"))?;
    if !equivalent(original, &target(original, &owner, port)?) {
        return Ok(original.to_vec());
    }
    // A nested lease must not restore the listener that this shutdown will stop.
    let mut recovered = mutable(&original_dict);
    for protocol in ["HTTP", "HTTPS", "SOCKS"] {
        recovered.set(
            CFString::new(&format!("{protocol}Enable")),
            CFNumber::from(0i32).as_CFType(),
        );
        recovered.remove(CFString::new(&format!("{protocol}Proxy")));
        recovered.remove(CFString::new(&format!("{protocol}Port")));
    }
    recovered.remove(CFString::new("AIResidentialGuardOwner"));
    bytes(&recovered.to_immutable())
}
// PAC/auto-discovery cannot be classified without executing external code.
pub fn uses_guard_or_unknown(snapshot: &[u8], guard_port: Option<u16>) -> Result<bool> {
    let d = dict(snapshot)?;
    let flag = |key: &str| -> Result<i64> {
        match d.find(CFString::new(key)) {
            None => Ok(0),
            Some(value) => value
                .downcast::<CFNumber>()
                .and_then(|n| n.to_i64())
                .ok_or_else(|| anyhow!("Invalid proxy flag")),
        }
    };
    if flag("ProxyAutoConfigEnable")? != 0 || flag("ProxyAutoDiscoveryEnable")? != 0 {
        return Ok(true);
    }
    for protocol in ["HTTP", "HTTPS", "SOCKS"] {
        if flag(&format!("{protocol}Enable"))? != 0 {
            let host = dict_value(&d, &format!("{protocol}Proxy"))?
                .downcast_into::<CFString>()
                .ok_or_else(|| anyhow!("Invalid proxy host"))?
                .to_string();
            let port = flag(&format!("{protocol}Port"))?;
            if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")
                && guard_port.is_none_or(|expected| port == i64::from(expected))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub fn same(a: &[u8], b: &[u8]) -> bool {
    match (dict(a), dict(b)) {
        (Ok(a), Ok(b)) => a.as_CFType() == b.as_CFType(),
        _ => false,
    }
}

fn normalized(snapshot: &[u8]) -> Result<Dict> {
    let mut d = mutable(&dict(snapshot)?);
    for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
        let key = CFString::new(key);
        if d.find(&key)
            .and_then(|v| v.downcast::<CFNumber>())
            .and_then(|v| v.to_i64())
            == Some(0)
        {
            d.remove(key);
        }
    }
    let url = CFString::new("ProxyAutoConfigURLString");
    if d.find(&url)
        .and_then(|v| v.downcast::<CFString>())
        .is_some_and(|v| v.to_string().is_empty())
    {
        d.remove(url);
    }
    let exceptions = CFString::new("ExceptionsList");
    if let Some(array) = d.find(&exceptions).and_then(|v| v.downcast::<CFArray>()) {
        let array = unsafe { CFArray::<CFType>::wrap_under_get_rule(array.as_concrete_TypeRef()) };
        let values: Vec<_> = array
            .iter()
            .filter(|v| {
                !v.downcast::<CFString>().is_some_and(|v| {
                    let value = v.to_string();
                    value.is_empty()
                        || (value.starts_with("There aren't any bypass domains set on ") && value.ends_with('.'))
                })
            })
            .map(|v| (*v).clone())
            .collect();
        if values.is_empty() {
            d.remove(exceptions);
        } else {
            d.set(exceptions, CFArray::from_CFTypes(&values).as_CFType());
        }
    }
    Ok(d.to_immutable())
}

// Ownership comparisons may ignore empty defaults; transaction preimages remain exact.
pub fn equivalent(a: &[u8], b: &[u8]) -> bool {
    match (normalized(a), normalized(b)) {
        (Ok(a), Ok(b)) => a.as_CFType() == b.as_CFType(),
        _ => false,
    }
}

pub fn reacquire_original(original: &[u8], applied: &[u8], current: &[u8], port: u16) -> Result<Option<Vec<u8>>> {
    let owner = dict(applied)?
        .find(CFString::new("AIResidentialGuardOwner"))
        .and_then(|v| v.downcast::<CFString>().map(|v| v.to_string()));
    let Some(owner) = owner.filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return Ok(None);
    };
    if !same(applied, &target(original, &owner, port)?) || !equivalent(applied, current) {
        return Ok(None);
    }
    let current = dict(current)?;
    let mut retained = mutable(&dict(original)?);
    // Preserve the original route for rollback; only empty-field representation follows the new preimage.
    for name in ["ExceptionsList", "ProxyAutoConfigURLString"] {
        let key = CFString::new(name);
        match current.find(&key) {
            Some(value) => retained.set(key, (*value).clone()),
            None => retained.remove(key),
        }
    }
    Ok(Some(bytes(&retained.to_immutable())?))
}

#[cfg(any(feature = "standalone", test))]
fn transaction_target(request: &crate::GuardProxyTransaction) -> Result<Vec<u8>> {
    use crate::GuardProxyUpdate;
    const MAX_SNAPSHOT: usize = 64 * 1024;
    ensure!(
        !request.service.is_empty()
            && request.service.len() <= 128
            && !request.revision.is_empty()
            && request.revision.len() <= 128
            && request.expected.len() <= MAX_SNAPSHOT,
        "Invalid proxy transaction bounds"
    );
    let expected = dict(&request.expected)?;
    let valid_token = |token: &str| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit());
    match &request.update {
        GuardProxyUpdate::Acquire { port, token } => {
            ensure!(*port != 0 && valid_token(token), "Invalid guard proxy target");
            target(&request.expected, token, *port)
        }
        GuardProxyUpdate::Restore { original } => {
            ensure!(original.len() <= MAX_SNAPSHOT, "Invalid proxy recovery bounds");
            let token = dict_value(&expected, "AIResidentialGuardOwner")?
                .downcast_into::<CFString>()
                .ok_or_else(|| anyhow!("Proxy ownership marker missing"))?
                .to_string();
            let port = dict_value(&expected, "HTTPPort")?
                .downcast_into::<CFNumber>()
                .and_then(|value| value.to_i64())
                .and_then(|value| u16::try_from(value).ok())
                .ok_or_else(|| anyhow!("Invalid guard proxy port"))?;
            ensure!(
                port != 0 && valid_token(&token) && same(&target(original, &token, port)?, &request.expected),
                "Recovery snapshot does not match the guard transaction"
            );
            Ok(original.clone())
        }
    }
}

#[cfg(any(feature = "standalone", test))]
fn check_preimage(
    request: &crate::GuardProxyTransaction,
    active_service: Option<&str>,
    revision: &[u8],
    current: &[u8],
) -> Result<()> {
    if matches!(request.update, crate::GuardProxyUpdate::Acquire { .. }) {
        ensure!(
            active_service == Some(request.service.as_str()),
            "Active network service changed; no proxy change applied"
        );
    }
    ensure!(
        request.revision == revision && same(&request.expected, current),
        "Network settings changed; no proxy change applied"
    );
    Ok(())
}

#[cfg(feature = "standalone")]
pub(crate) fn commit(request: &crate::GuardProxyTransaction) -> Result<crate::GuardProxyCommit> {
    let updated = transaction_target(request)?;
    let preferences = Locked::open_privileged()?;
    let active_service = match request.update {
        crate::GuardProxyUpdate::Acquire { .. } => Some(active_service()?),
        crate::GuardProxyUpdate::Restore { .. } => None,
    };
    check_preimage(
        request,
        active_service.as_deref(),
        &preferences.signature()?,
        &preferences.snapshot(&request.service)?,
    )?;
    preferences.write(&request.service, &updated)?;
    ensure!(
        same(&preferences.snapshot(&request.service)?, &updated),
        "Proxy write readback failed"
    );
    Ok(crate::GuardProxyCommit {
        revision: preferences.signature()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_defaults_allow_reacquisition_without_losing_the_original_proxy() -> Result<()> {
        for (url, enabled, bypass) in [
            ("", 0, ""),
            ("https://fixture.invalid/pac", 1, ""),
            ("", 0, "There aren't any bypass domains set on Wi-Fi."),
            (
                "https://fixture.invalid/pac",
                1,
                "There aren't any bypass domains set on Ethernet.",
            ),
        ] {
            let original = bytes(&CFDictionary::from_CFType_pairs(&[
                (CFString::new("HTTPEnable"), CFNumber::from(1i32).as_CFType()),
                (
                    CFString::new("HTTPProxy"),
                    CFString::new("proxy.fixture.invalid").as_CFType(),
                ),
                (CFString::new("HTTPPort"), CFNumber::from(3128i32).as_CFType()),
                (
                    CFString::new("ProxyAutoConfigEnable"),
                    CFNumber::from(enabled).as_CFType(),
                ),
                (
                    CFString::new("ProxyAutoConfigURLString"),
                    CFString::new(url).as_CFType(),
                ),
                (
                    CFString::new("ExceptionsList"),
                    CFArray::<CFString>::from_CFTypes(&[]).as_CFType(),
                ),
            ]))?;
            let applied = target(&original, &"ab".repeat(32), 17890)?;
            let mut rewritten = mutable(&dict(&applied)?);
            for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
                rewritten.remove(CFString::new(key));
            }
            if url.is_empty() {
                rewritten.remove(CFString::new("ProxyAutoConfigURLString"));
            }
            rewritten.set(
                CFString::new("ExceptionsList"),
                CFArray::from_CFTypes(&[CFString::new(bypass)]).as_CFType(),
            );
            let current = bytes(&rewritten.to_immutable())?;
            assert!(!same(&applied, &current));
            assert!(equivalent(&applied, &current));
            let retained = reacquire_original(&original, &applied, &current, 17890)?
                .ok_or_else(|| anyhow!("Equivalent defaults must allow reacquisition"))?;
            assert!(equivalent(&original, &retained));
            assert!(dict_value(&dict(&retained)?, "ProxyAutoConfigEnable")? == CFNumber::from(enabled).as_CFType());
            let acquire = crate::GuardProxyTransaction {
                service: "fixture".into(),
                revision: vec![2],
                expected: current.clone(),
                update: crate::GuardProxyUpdate::Acquire {
                    port: 17890,
                    token: "cd".repeat(32),
                },
            };
            let new_applied = transaction_target(&acquire)?;
            assert!(check_preimage(&acquire, Some("fixture"), &[2], &current).is_ok());
            assert!(check_preimage(&acquire, Some("fixture"), &[3], &current).is_err());
            assert!(check_preimage(&acquire, Some("fixture"), &[2], &applied).is_err());
            let restore = crate::GuardProxyTransaction {
                service: "fixture".into(),
                revision: vec![3],
                expected: new_applied.clone(),
                update: crate::GuardProxyUpdate::Restore {
                    original: retained.clone(),
                },
            };
            assert!(same(&transaction_target(&restore)?, &retained));
            assert!(check_preimage(&restore, None, &[3], &new_applied).is_ok());
            assert!(check_preimage(&restore, None, &[4], &new_applied).is_err());
        }
        Ok(())
    }

    #[test]
    fn reacquisition_rejects_changed_routes_bypass_and_ownership() -> Result<()> {
        let original = bytes(&CFDictionary::from_CFType_pairs(&[]))?;
        let applied = target(&original, &"ab".repeat(32), 17890)?;
        for (key, value) in [
            ("AIResidentialGuardOwner", CFString::new(&"cd".repeat(32)).as_CFType()),
            ("HTTPProxy", CFString::new("127.0.0.2").as_CFType()),
            ("HTTPPort", CFNumber::from(17891i32).as_CFType()),
            ("HTTPEnable", CFNumber::from(0i32).as_CFType()),
            ("HTTPSPort", CFNumber::from(17891i32).as_CFType()),
            ("SOCKSPort", CFNumber::from(17891i32).as_CFType()),
            ("ProxyAutoConfigEnable", CFNumber::from(1i32).as_CFType()),
            ("ProxyAutoDiscoveryEnable", CFNumber::from(1i32).as_CFType()),
            (
                "ProxyAutoConfigURLString",
                CFString::new("https://fixture.invalid/pac").as_CFType(),
            ),
            (
                "ExceptionsList",
                CFArray::from_CFTypes(&[CFString::new("claude.ai")]).as_CFType(),
            ),
            (
                "ExceptionsList",
                CFArray::from_CFTypes(&[
                    CFString::new("There aren't any bypass domains set on Wi-Fi."),
                    CFString::new("claude.ai"),
                ])
                .as_CFType(),
            ),
            ("ExceptionsList", CFString::new("").as_CFType()),
            ("ExcludeSimpleHostnames", CFNumber::from(1i32).as_CFType()),
        ] {
            let mut changed = mutable(&dict(&applied)?);
            changed.set(CFString::new(key), value);
            let changed = bytes(&changed.to_immutable())?;
            assert!(!equivalent(&applied, &changed), "{key}");
            assert!(
                reacquire_original(&original, &applied, &changed, 17890)?.is_none(),
                "{key}"
            );
        }
        assert!(!equivalent(b"bad", b"bad"));
        Ok(())
    }

    #[test]
    fn normalized_nested_guard_recovery_cannot_restore_the_stopping_listener() -> Result<()> {
        let original = bytes(&CFDictionary::from_CFType_pairs(&[]))?;
        let mut previous = mutable(&dict(&target(&original, &"ab".repeat(32), 7890)?)?);
        for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
            previous.remove(CFString::new(key));
        }
        previous.set(
            CFString::new("ExceptionsList"),
            CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
        );
        let previous = bytes(&previous.to_immutable())?;
        let applied = target(&previous, &"cd".repeat(32), 7890)?;
        let recovered = recovery_snapshot(&previous, &applied)?;
        assert!(!uses_guard_or_unknown(&recovered, Some(7890))?);
        assert!(!dict(&recovered)?.contains_key(&CFString::new("AIResidentialGuardOwner")));
        let restore = crate::GuardProxyTransaction {
            service: "fixture".into(),
            revision: vec![3],
            expected: applied,
            update: crate::GuardProxyUpdate::Restore {
                original: recovered.clone(),
            },
        };
        assert!(same(&transaction_target(&restore)?, &recovered));
        Ok(())
    }

    #[test]
    fn external_proxy_and_unknown_pac_are_not_conflated() -> Result<()> {
        let original = CFDictionary::from_CFType_pairs(&[
            (CFString::new("HTTPEnable"), CFNumber::from(1i32).as_CFType()),
            (CFString::new("HTTPProxy"), CFString::new("127.0.0.1").as_CFType()),
            (CFString::new("HTTPPort"), CFNumber::from(7890i32).as_CFType()),
        ]);
        let encoded = bytes(&original)?;
        assert!(!uses_guard_or_unknown(&encoded, Some(17890))?);
        assert!(uses_guard_or_unknown(
            &target(&encoded, "fixture", 17890)?,
            Some(17890)
        )?);
        let mut pac = mutable(&original);
        pac.set(CFString::new("ProxyAutoConfigEnable"), CFNumber::from(1i32).as_CFType());
        assert!(uses_guard_or_unknown(&bytes(&pac.to_immutable())?, Some(17890))?);
        assert!(uses_guard_or_unknown(&[], Some(17890)).is_err());
        Ok(())
    }
    #[test]
    fn read_only_handle_cannot_write() {
        let reader = Locked::read_only();
        assert!(!reader.1);
        assert!(reader.write("not-a-service", &[]).is_err());
    }
    #[test]
    fn target_preserves_unrelated_settings_and_never_reuses_owner() -> Result<()> {
        let original = CFDictionary::from_CFType_pairs(&[
            (CFString::new("HTTPEnable"), CFNumber::from(0i32).as_CFType()),
            (
                CFString::new("ProxyAutoConfigURLString"),
                CFString::new("https://fixture.invalid/pac").as_CFType(),
            ),
            (
                CFString::new("ExceptionsList"),
                CFString::new("fixture-only").as_CFType(),
            ),
        ]);
        let before = bytes(&original)?;
        let a = target(&before, "first-test-owner", 17890)?;
        let b = target(&before, "second-test-owner", 17890)?;
        assert!(!same(&a, &b));
        assert!(!same(&a, &before));
        assert!(same(&before, &bytes(&original)?));
        let d = dict(&a)?;
        assert!(dict_value(&d, "ProxyAutoConfigURLString")? == dict_value(&original, "ProxyAutoConfigURLString")?);
        assert!(dict_value(&d, "ExceptionsList")? == dict_value(&original, "ExceptionsList")?);
        for field in ["HTTPPort", "HTTPSPort", "SOCKSPort"] {
            assert!(dict_value(&d, field)? == CFNumber::from(17890i32).as_CFType());
        }
        for field in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
            assert!(dict_value(&d, field)? == CFNumber::from(0i32).as_CFType());
        }
        Ok(())
    }
    #[test]
    fn nested_guard_recovery_cannot_restore_the_stopping_listener() -> Result<()> {
        let original = bytes(&CFDictionary::from_CFType_pairs(&[(
            CFString::new("ExceptionsList"),
            CFString::new("fixture-only").as_CFType(),
        )]))?;
        let previous = target(&original, &"ab".repeat(32), 7890)?;
        let applied = target(&previous, &"cd".repeat(32), 7890)?;
        let recovered = recovery_snapshot(&previous, &applied)?;
        let restored = dict(&recovered)?;
        for protocol in ["HTTP", "HTTPS", "SOCKS"] {
            assert!(dict_value(&restored, &format!("{protocol}Enable"))? == CFNumber::from(0i32).as_CFType());
            assert!(!restored.contains_key(&CFString::new(&format!("{protocol}Proxy"))));
            assert!(!restored.contains_key(&CFString::new(&format!("{protocol}Port"))));
        }
        assert!(!restored.contains_key(&CFString::new("AIResidentialGuardOwner")));
        assert!(dict_value(&restored, "ExceptionsList")? == dict_value(&dict(&original)?, "ExceptionsList")?);
        assert!(!uses_guard_or_unknown(&recovered, Some(7890))?);
        let request = crate::GuardProxyTransaction {
            service: "fixture".into(),
            revision: vec![1, 2],
            expected: applied.clone(),
            update: crate::GuardProxyUpdate::Restore {
                original: recovered.clone(),
            },
        };
        assert!(same(&transaction_target(&request)?, &recovered));
        assert!(check_preimage(&request, None, &[1, 2], &applied).is_ok());
        assert!(check_preimage(&request, None, &[1, 3], &applied).is_err());
        Ok(())
    }
    #[test]
    fn recovery_preserves_external_and_different_port_proxies() -> Result<()> {
        let original = bytes(&CFDictionary::from_CFType_pairs(&[
            (CFString::new("HTTPEnable"), CFNumber::from(1i32).as_CFType()),
            (CFString::new("HTTPProxy"), CFString::new("127.0.0.1").as_CFType()),
            (CFString::new("HTTPPort"), CFNumber::from(7890i32).as_CFType()),
            (CFString::new("ProxyAutoConfigEnable"), CFNumber::from(1i32).as_CFType()),
            (
                CFString::new("ProxyAutoConfigURLString"),
                CFString::new("https://fixture.invalid/pac").as_CFType(),
            ),
        ]))?;
        let applied = target(&original, &"cd".repeat(32), 7890)?;
        assert!(same(&recovery_snapshot(&original, &applied)?, &original));
        let previous = target(&original, &"ab".repeat(32), 17890)?;
        let applied = target(&previous, &"cd".repeat(32), 7890)?;
        assert!(same(&recovery_snapshot(&previous, &applied)?, &previous));
        let mut changed = mutable(&dict(&target(&original, &"ab".repeat(32), 7890)?)?);
        changed.set(CFString::new("ProxyAutoConfigEnable"), CFNumber::from(1i32).as_CFType());
        let changed = bytes(&changed.to_immutable())?;
        assert!(same(&recovery_snapshot(&changed, &applied)?, &changed));
        Ok(())
    }
    #[test]
    fn corrupt_snapshots_never_match() {
        assert!(!same(b"bad", b"bad"));
    }

    #[test]
    fn service_transaction_preserves_ownership_and_rejects_stale_recovery() -> Result<()> {
        use crate::{GuardProxyTransaction, GuardProxyUpdate};
        let original = bytes(&CFDictionary::from_CFType_pairs(&[(
            CFString::new("HTTPEnable"),
            CFNumber::from(0i32).as_CFType(),
        )]))?;
        let mut request = GuardProxyTransaction {
            service: "fixture".into(),
            revision: vec![1, 2],
            expected: original.clone(),
            update: GuardProxyUpdate::Acquire {
                port: 17890,
                token: "ab".repeat(32),
            },
        };
        let applied = transaction_target(&request)?;
        assert!(check_preimage(&request, Some("fixture"), &[1, 2], &original).is_ok());
        assert!(check_preimage(&request, Some("other-service"), &[1, 2], &original).is_err());
        assert!(check_preimage(&request, None, &[1, 2], &original).is_err());
        assert!(check_preimage(&request, Some("fixture"), &[1, 3], &original).is_err());
        assert!(check_preimage(&request, Some("fixture"), &[1, 2], &applied).is_err());
        request.expected = applied;
        request.update = GuardProxyUpdate::Restore {
            original: original.clone(),
        };
        assert!(same(&transaction_target(&request)?, &original));
        assert!(check_preimage(&request, Some("other-service"), &[1, 2], &request.expected).is_ok());
        assert!(check_preimage(&request, None, &[1, 2], &request.expected).is_ok());
        assert!(check_preimage(&request, None, &[1, 3], &request.expected).is_err());
        assert!(check_preimage(&request, None, &[1, 2], &original).is_err());
        request.expected = original;
        assert!(transaction_target(&request).is_err());
        Ok(())
    }
}
